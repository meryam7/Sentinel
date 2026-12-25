from datetime import datetime, timedelta

from fastapi import APIRouter, Query
from sqlalchemy import func, select

from app.api.deps import WsMember
from app.api.overview import ATTEMPT, FAILED, ORIGIN, bucket
from app.api.schemas import IncidentOut
from app.detection.engine import event_range
from app.detection.rules import SEVERITY_ORDER
from app.ml import service as ml
from app.models import AnomalyScore, Event, Finding, Incident, IngestionJob

router = APIRouter(prefix="/orgs/{org_id}/workspaces/{workspace_id}/dashboard", tags=["Dashboard"])
FAILED_LOGIN = ATTEMPT & FAILED


def _totals(ctx, start: datetime, end: datetime) -> dict:
    events, failed, sources = ctx.db.execute(
        select(func.count(), func.count().filter(FAILED_LOGIN), func.count(Event.src_ip.distinct()))
        .where(Event.workspace_id == ctx.workspace_id, Event.ts > start, Event.ts <= end)).one()
    findings, anomalies = ctx.db.execute(
        select(func.count(), func.count().filter(Finding.kind == "anomaly"))
        .where(Finding.workspace_id == ctx.workspace_id, Finding.window_start > start,
               Finding.window_start <= end)).one()
    return {"events": events, "failed_logins": failed, "source_addresses": sources, "findings": findings,
            "anomalies": anomalies}


def _series(ctx, start: datetime, end: datetime, size: timedelta) -> list[dict]:
    slot = func.date_bin(size, Event.ts, ORIGIN)
    rows = {r[0]: r[1:] for r in ctx.db.execute(
        select(slot, func.count(), func.count().filter(FAILED_LOGIN),
               *(func.count().filter(Event.category == c) for c in ("authentication", "web", "firewall")))
        .where(Event.workspace_id == ctx.workspace_id, Event.ts > start, Event.ts <= end).group_by(slot))}
    out, at = [], ORIGIN + (start - ORIGIN) // size * size
    while at <= end:
        total, failed, auth, web, firewall = rows.get(at, (0, 0, 0, 0, 0))
        out.append({"ts": at, "events": total, "failed_logins": failed, "authentication": auth, "web": web,
                    "firewall": firewall, "other": total - auth - web - firewall})
        at += size
    return out


@router.get("")
def dashboard(ctx: WsMember, days: int = Query(7, ge=0, le=3650, description="0 means all stored data")) -> dict:
    """Everything here is computed from stored rows.

    Imported logs are often old, so the period ends at the newest stored event rather than now.
    """
    db, wid = ctx.db, ctx.workspace_id
    first, last = event_range(db, wid)
    jobs, invalid = db.execute(select(func.count(), func.coalesce(func.sum(IngestionJob.invalid), 0))
                               .where(IngestionJob.workspace_id == wid)).one()
    if last is None:
        return {"empty": True, "ingestions": jobs}
    start = last - timedelta(days=days) if days else first - timedelta(microseconds=1)
    span = last - start
    size = bucket(span)
    has_previous = bool(days) and first <= start
    in_range = (Finding.workspace_id == wid, Finding.window_start > start, Finding.window_start <= last)

    severity = dict(
        db.execute(select(Finding.severity, func.count()).where(*in_range).group_by(Finding.severity)).all())
    statuses = dict(db.execute(select(Finding.status, func.count()).where(*in_range).group_by(Finding.status)).all())
    sources = db.execute(
        select(Event.src_ip, func.count().label("n"), func.count().filter(FAILED_LOGIN),
               func.count().filter(Event.outcome == "failure"), func.max(Event.ts))
        .where(Event.workspace_id == wid, Event.ts > start, Event.ts <= last, Event.src_ip.is_not(None))
        .group_by(Event.src_ip).order_by(func.count().desc(), Event.src_ip).limit(8)).all()
    flagged = dict(db.execute(select(Finding.entity, func.count()).where(
        *in_range, Finding.entity_type == "src_ip", Finding.entity.in_([s[0] for s in sources]))
        .group_by(Finding.entity)).all())
    incidents = db.scalars(select(Incident).where(Incident.workspace_id == wid)
                           .order_by(Incident.created_at.desc()).limit(6)).all()
    open_incidents = db.scalar(select(func.count()).where(
        Incident.workspace_id == wid, Incident.status.not_in(("resolved", "false_positive"))))

    model_stats = None
    if model := ml.active_model(db, wid):
        scored, hits, top = db.execute(
            select(func.count(), func.count().filter(AnomalyScore.is_anomaly), func.max(AnomalyScore.score))
            .where(AnomalyScore.model_id == model.id, AnomalyScore.window_start > start - timedelta(
                minutes=model.params["window_minutes"]), AnomalyScore.window_start <= last)).one()
        model_stats = {"id": model.id, "version": model.version, "threshold": model.threshold,
                       "trained_at": model.trained_at, "windows_scored": scored, "windows_flagged": hits,
                       "highest_score": top, **ml.triage_metrics(db, model)}

    previous_start = start - span
    return {
        "empty": False, "ingestions": jobs, "invalid_records": invalid,
        "range": {"start": start, "end": last, "first_event": first, "last_event": last,
                  "bucket_minutes": int(size.total_seconds() // 60)},
        "totals": _totals(ctx, start, last) | {"open_incidents": open_incidents},
        # None when the data does not reach back to the previous period: a comparison would mislead.
        "previous": _totals(ctx, previous_start, start) | {
            "start": previous_start, "end": start,
            "complete": first <= previous_start + size} if has_previous else None,
        "trend": _series(ctx, start, last, size),
        "previous_trend": _series(ctx, previous_start, start, size) if has_previous else [],
        "severity": [{"severity": s, "count": severity.get(s, 0)} for s in reversed(SEVERITY_ORDER)],
        "finding_status": statuses,
        "top_sources": [{"src_ip": ip, "events": n, "failed_logins": f, "failures": e, "last_seen": seen,
                         "findings": flagged.get(ip, 0)} for ip, n, f, e, seen in sources],
        "recent_incidents": [IncidentOut.model_validate(i) for i in incidents],
        "model": model_stats,
    }
