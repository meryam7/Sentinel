"""Loads events, runs detectors and stores findings."""
import uuid
from collections import Counter
from datetime import datetime, timedelta

import pandas as pd
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.detection.rules import RULE_TYPES, SEVERITY_ORDER, Candidate
from app.models import DetectionRule, Event, Finding

COLUMNS = ("id", "ts", "category", "action", "outcome", "src_ip", "username", "path", "status_code", "dst_port",
           "bytes", "user_agent", "country", "session_seconds")
TEXT_COLUMNS = ("category", "action", "outcome", "src_ip", "username", "path", "user_agent", "country")


def load_events(db: Session, workspace_id: uuid.UUID, start: datetime, end: datetime) -> pd.DataFrame:
    query = (
        select(*(getattr(Event, c) for c in COLUMNS))
        .where(Event.workspace_id == workspace_id, Event.ts >= start, Event.ts <= end)
        .order_by(Event.ts, Event.id)
    )
    return to_frame(db.execute(query).all())


def to_frame(rows: list) -> pd.DataFrame:
    df = pd.DataFrame([tuple(r) for r in rows], columns=list(COLUMNS))
    df["ts"] = pd.to_datetime(df["ts"], utc=True)
    for column in TEXT_COLUMNS:
        df[column] = df[column].astype("str")
    for column in ("status_code", "dst_port", "bytes", "session_seconds"):
        df[column] = pd.to_numeric(df[column]).astype("float64")
    return df


def event_range(db: Session, workspace_id: uuid.UUID) -> tuple[datetime | None, datetime | None]:
    return db.execute(select(func.min(Event.ts), func.max(Event.ts)).where(Event.workspace_id == workspace_id)).one()


def lock_workspace(db: Session, workspace_id: uuid.UUID) -> None:
    """Serializes detection per workspace until the transaction ends, so parallel imports cannot duplicate."""
    db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:k, 0))"), {"k": f"detect:{workspace_id}"})


def store(db: Session, *, org_id, workspace_id, kind: str, detector_key: str, candidate: Candidate,
          rule_id=None, model_id=None) -> Finding | None:
    """Inserts a finding, or refreshes the one already covering this activity. Returns only new findings.

    Triage state is never overwritten: re-running detection cannot undo an analyst's decision.
    """
    c = candidate
    existing = db.scalars(
        select(Finding).where(
            Finding.workspace_id == workspace_id, Finding.detector_key == detector_key, Finding.entity == c.entity,
            Finding.entity_type == c.entity_type,
            # Hourly windows only touch at their edges, so a shared boundary is not an overlap for them.
            (Finding.window_start < c.window_end) & (Finding.window_end > c.window_start)
            | (Finding.window_start == c.window_start),
        ).order_by(Finding.window_start).limit(1)
    ).first()
    if existing:
        if c.event_count >= existing.event_count:
            existing.window_start = min(existing.window_start, c.window_start)
            existing.window_end = max(existing.window_end, c.window_end)
            existing.event_count, existing.score = c.event_count, c.score
            existing.title, existing.description, existing.evidence = c.title[:200], c.description, c.evidence
            existing.severity = max(existing.severity, c.severity, key=SEVERITY_ORDER.index)
            existing.model_id = model_id or existing.model_id
        return None
    finding = Finding(
        org_id=org_id, workspace_id=workspace_id, kind=kind, detector_key=detector_key, rule_id=rule_id,
        model_id=model_id, title=c.title[:200], description=c.description[:2000], severity=c.severity,
        entity_type=c.entity_type, entity=c.entity[:255], window_start=c.window_start, window_end=c.window_end,
        event_count=c.event_count, score=c.score, evidence=c.evidence,
    )
    db.add(finding)
    db.flush()
    return finding


def run_rules(db: Session, org_id: uuid.UUID, workspace_id: uuid.UUID, start: datetime, end: datetime) -> list[Finding]:
    """Runs every enabled rule over [start, end], reading extra history where a rule needs it."""
    rules = db.scalars(select(DetectionRule).where(DetectionRule.org_id == org_id, DetectionRule.enabled)).all()
    if not rules:
        return []
    lock_workspace(db, workspace_id)
    lookbacks = {r.id: RULE_TYPES[r.type].lookback(r.params) for r in rules}
    # Events just after the range matter too: a file may fill a gap before data that is already stored.
    margin = timedelta(hours=1)
    events = load_events(db, workspace_id, start - max(lookbacks.values()), end + margin)
    created = []
    for rule in rules:
        frame = events[events["ts"] >= start - lookbacks[rule.id]]
        for candidate in RULE_TYPES[rule.type].detect(frame, rule.params, rule.severity):
            if candidate.window_end < start:
                continue
            finding = store(db, org_id=org_id, workspace_id=workspace_id, kind="rule", detector_key=str(rule.id),
                            rule_id=rule.id, candidate=candidate)
            if finding:
                created.append(finding)
    return created


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    return dict(Counter(f.severity for f in findings))


def seed_rules(db: Session, org_id: uuid.UUID) -> None:
    for t in RULE_TYPES.values():
        db.add(DetectionRule(org_id=org_id, type=t.key, name=t.name, description=t.description, severity=t.severity,
                             is_default=True, params={k: v.default for k, v in t.params.items()}))
