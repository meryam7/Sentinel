"""Connects the pipeline to stored events, models and findings."""
import uuid
from datetime import UTC, datetime, timedelta
from itertools import batched

import pandas as pd
from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session, undefer

from app.core.config import get_settings
from app.detection.engine import event_range, load_events, lock_workspace, store
from app.detection.rules import Candidate
from app.ml import pipeline
from app.ml.features import FEATURE_NAMES, build_features
from app.models import AnomalyScore, Event, Finding, MLModel


def next_version(db: Session, workspace_id: uuid.UUID) -> int:
    return (db.scalar(select(func.max(MLModel.version)).where(MLModel.workspace_id == workspace_id)) or 0) + 1


def active_model(db: Session, workspace_id: uuid.UUID) -> MLModel | None:
    return db.scalar(select(MLModel).where(MLModel.workspace_id == workspace_id, MLModel.status == "active")
                     .options(undefer(MLModel.artifact)))


def _without_confirmed(db: Session, workspace_id: uuid.UUID, x: pd.DataFrame, minutes: int) -> pd.DataFrame:
    """Leaves out activity analysts confirmed as malicious, so the model does not learn it as normal."""
    rows = db.execute(select(Finding.entity, Finding.window_start, Finding.window_end).where(
        Finding.workspace_id == workspace_id, Finding.status == "confirmed", Finding.entity_type == "src_ip"))
    ips, starts = x.index.get_level_values("src_ip"), x.index.get_level_values("window_start")
    keep = pd.Series(True, index=x.index)
    for ip, start, end in rows:
        keep &= ~((ips == ip) & (starts <= end) & (starts + pd.Timedelta(minutes=minutes) > start))
    return x[keep.to_numpy()]


def train_model(db: Session, model: MLModel) -> None:
    p = model.params
    first, last = event_range(db, model.workspace_id)
    if last is None:
        raise pipeline.NotEnoughData("Import events before training a model.")
    start = max(first, last - timedelta(days=p["training_days"]))
    x = build_features(load_events(db, model.workspace_id, start, last), p["window_minutes"])
    total = len(x)
    if p["exclude_confirmed"]:
        x = _without_confirmed(db, model.workspace_id, x, p["window_minutes"])
    bundle, threshold, metrics = pipeline.train(x, window_minutes=p["window_minutes"],
                                                contamination=p["contamination"], n_estimators=p["n_estimators"])
    metrics["excluded_windows"] = total - len(x)
    model.artifact, model.artifact_hmac = pipeline.dump(bundle, get_settings().signing_key)
    model.threshold, model.metrics, model.trained_at = threshold, metrics, datetime.now(UTC)
    model.status = "ready"
    db.flush()


def activate(db: Session, model: MLModel) -> None:
    db.execute(update(MLModel).where(MLModel.workspace_id == model.workspace_id, MLModel.status == "active")
               .values(status="ready"))
    model.status = "active"
    db.flush()


def score_range(db: Session, model: MLModel, start: datetime, end: datetime) -> list[Finding]:
    """Scores every window touching [start, end] and returns the findings that are new."""
    if not model.artifact:
        return []
    bundle = pipeline.load(model.artifact, model.artifact_hmac, get_settings().signing_key)
    minutes = bundle.window_minutes
    lock_workspace(db, model.workspace_id)
    # Whole windows only: a partial one would understate every count.
    start = pd.Timestamp(start).floor(f"{minutes}min").to_pydatetime()
    end = (pd.Timestamp(end).floor(f"{minutes}min") + pd.Timedelta(minutes=minutes)).to_pydatetime()
    x = build_features(load_events(db, model.workspace_id, start, end - timedelta(microseconds=1)), minutes)
    if x.empty:
        return []
    result = pipeline.score(bundle, x, model.threshold)
    rows = [
        {"org_id": model.org_id, "workspace_id": model.workspace_id, "model_id": model.id, "src_ip": ip,
         "window_start": window.to_pydatetime(), "score": float(s), "is_anomaly": bool(flag), "lof_agrees": bool(lof),
         "features": dict(zip(FEATURE_NAMES, (round(float(v), 4) for v in values), strict=True))}
        for (ip, window), s, flag, lof, values in zip(
            x.index, result["score"], result["is_anomaly"], result["lof_agrees"], x.to_numpy(), strict=True)
    ]
    for chunk in batched(rows, 1000):
        stmt = insert(AnomalyScore).values(list(chunk))
        db.execute(stmt.on_conflict_do_update(
            index_elements=["model_id", "src_ip", "window_start"],
            set_={c: stmt.excluded[c] for c in ("score", "is_anomaly", "lof_agrees", "features")}))
    created = []
    for candidate in _candidates(bundle, x, result, model, minutes):
        candidate.evidence["event_ids"] = db.scalars(
            select(Event.id).where(Event.workspace_id == model.workspace_id, Event.src_ip == candidate.entity,
                                   Event.ts >= candidate.window_start, Event.ts < candidate.window_end)
            .order_by(Event.ts).limit(100)).all()
        finding = store(db, org_id=model.org_id, workspace_id=model.workspace_id, kind="anomaly", detector_key="ml",
                        model_id=model.id, candidate=candidate)
        if finding:
            created.append(finding)
    return created


def _candidates(bundle, x: pd.DataFrame, result: pd.DataFrame, model: MLModel, minutes: int) -> list[Candidate]:
    flagged = result[result["is_anomaly"].astype(bool)]
    step = pd.Timedelta(minutes=minutes)
    out = []
    for ip, group in flagged.groupby(level="src_ip", sort=False):
        group = group.sort_index(level="window_start")
        windows = group.index.get_level_values("window_start").to_series(index=range(len(group)))
        # Neighbouring windows are one episode.
        for _, members in windows.groupby((windows.diff() != step).cumsum()):
            part = group.iloc[members.index]
            peak = part["score"].astype(float).idxmax()
            row = x.loc[peak]
            reasons = pipeline.explain(bundle, row)
            agrees = bool(part["lof_agrees"].any())
            text = "Compared with the training data, the largest differences are: " + "; ".join(
                f"{r['label'].lower()} {r['value']:g} (typical {r['typical']:g})" for r in reasons) + "."
            text += " Unusual does not mean malicious; review the events."
            out.append(Candidate(
                "src_ip", str(ip), members.iloc[0].to_pydatetime(), (members.iloc[-1] + step).to_pydatetime(),
                int(x.loc[part.index, "event_count"].sum()), f"Unusual activity from {ip}", text,
                # Capped at medium: an outlier alone does not justify a higher severity.
                "medium" if agrees else "low", round(float(part["score"].max()), 4),
                {"reasons": reasons, "lof_agrees": agrees, "threshold": round(model.threshold, 4),
                 "model_version": model.version, "windows": len(part)},
            ))
    return out


def triage_metrics(db: Session, model: MLModel) -> dict:
    """Precision according to analysts. Recall is unknown because misses are never reviewed."""
    counts = dict(db.execute(
        select(Finding.status, func.count()).where(
            Finding.workspace_id == model.workspace_id, Finding.kind == "anomaly",
            Finding.model_id == model.id).group_by(Finding.status)).all())
    confirmed, rejected = counts.get("confirmed", 0), counts.get("false_positive", 0)
    reviewed = confirmed + rejected
    return {"findings": sum(counts.values()), "confirmed": confirmed, "false_positive": rejected,
            "reviewed_precision": round(confirmed / reviewed, 3) if reviewed else None}
