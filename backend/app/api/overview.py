"""Plain figures for people who manage the work rather than investigate it: accounts and imported files."""
import uuid
from datetime import UTC, datetime, timedelta
from typing import Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import APIRouter, HTTPException, Query
from sqlalchemy import case, func, select, text

from app.api.deps import WsMember, like
from app.api.schemas import FindingOut
from app.detection.engine import event_range
from app.detection.rules import SEVERITY_ORDER
from app.models import Event, Finding, Incident, IngestionJob, User

router = APIRouter(prefix="/orgs/{org_id}/workspaces/{workspace_id}/overview", tags=["Overview"])

# A sign-in attempt. Session open and close messages describe the same sign-in again.
ATTEMPT = (Event.category == "authentication") & Event.outcome.in_(("success", "failure")) & ~Event.action.regexp_match(
    "session|logout|log_out|logoff")
FAILED = Event.outcome == "failure"
# This many failures from one address in the hour before a success make that success worth checking.
SUSPECT_FAILURES = 5
ORIGIN = datetime(2000, 1, 3, tzinfo=UTC)

# Events behind a finding. Evidence stores a limited number of ids, so when there were more events than ids,
# those of the same address, account or category in the same period count too.
# Two separate lookups let each use its own index.
EVIDENCE_EVENTS = """
    FROM (
        SELECT v.ingestion_id FROM jsonb_array_elements_text(findings.evidence->'event_ids') x(id)
        JOIN events v ON v.id = x.id::bigint AND v.workspace_id = findings.workspace_id
        UNION ALL
        SELECT v.ingestion_id FROM events v
        WHERE findings.event_count > jsonb_array_length(findings.evidence->'event_ids')
            AND v.workspace_id = findings.workspace_id
            AND v.ts >= findings.window_start AND v.ts <= findings.window_end
            AND findings.entity = CASE findings.entity_type WHEN 'src_ip' THEN v.src_ip
                WHEN 'username' THEN v.username ELSE v.category END
    ) e WHERE true
"""

SUCCESS_AFTER_FAILURES = text("""
    SELECT username, src_ip, ts, failures FROM (
        SELECT username, src_ip, ts, outcome,
               count(*) FILTER (WHERE outcome = 'failure') OVER (
                   PARTITION BY username, src_ip ORDER BY ts
                   RANGE BETWEEN INTERVAL '1 hour' PRECEDING AND CURRENT ROW) AS failures
        FROM events
        WHERE workspace_id = :ws AND category = 'authentication' AND outcome IN ('success', 'failure')
          AND action !~ 'session|logout|log_out|logoff' AND username IS NOT NULL AND src_ip IS NOT NULL
          AND (CAST(:job AS uuid) IS NULL OR ingestion_id = CAST(:job AS uuid))
          AND (CAST(:start AS timestamptz) IS NULL OR ts > CAST(:start AS timestamptz))
    ) attempts
    WHERE outcome = 'success' AND failures >= :minimum
    ORDER BY ts
""")


def bucket(span: timedelta) -> timedelta:
    for limit, size in ((timedelta(days=2), timedelta(hours=1)), (timedelta(days=14), timedelta(hours=6)),
                        (timedelta(days=120), timedelta(days=1))):
        if span <= limit:
            return size
    return timedelta(days=7)


def _trend(db, where: list, first: datetime, last: datetime) -> dict:
    size = bucket(last - first)
    slot = func.date_bin(size, Event.ts, ORIGIN)
    rows = {ts: (f, s) for ts, f, s in db.execute(
        select(slot, func.count().filter(FAILED), func.count().filter(~FAILED)).where(*where, ATTEMPT).group_by(slot))}
    points, at = [], ORIGIN + (first - ORIGIN) // size * size
    while at <= last:
        failed, succeeded = rows.get(at, (0, 0))
        points.append({"ts": at, "failed": failed, "succeeded": succeeded})
        at += size
    return {"bucket_minutes": int(size.total_seconds() // 60), "points": points}


def _heatmap(db, where: list, zone: ZoneInfo) -> list[dict]:
    """Failed sign-ins by weekday (0 is Monday) and hour in the reader's time zone."""
    hour = func.date_trunc("hour", Event.ts)
    cells: dict[tuple[int, int], int] = {}
    for ts, n in db.execute(select(hour, func.count()).where(*where, ATTEMPT, FAILED).group_by(hour)):
        local = ts.astimezone(zone)
        key = (local.weekday(), local.hour)
        cells[key] = cells.get(key, 0) + n
    return [{"weekday": d, "hour": h, "failed": n} for (d, h), n in sorted(cells.items())]


def _scope(ctx, days: int, file_id: uuid.UUID | None):
    """Filters shared by every figure on the page, so that they always agree."""
    if file_id:
        ctx.get(IngestionJob, file_id)
        return [Event.workspace_id == ctx.workspace_id, Event.ingestion_id == file_id], None
    _, last = event_range(ctx.db, ctx.workspace_id)
    start = last - timedelta(days=days) if days and last else None
    where = [Event.workspace_id == ctx.workspace_id]
    return (where + [Event.ts > start] if start else where), start


@router.get("")
def overview(ctx: WsMember, days: int = Query(7, ge=0, le=3650, description="0 means all stored data"),
             file_id: uuid.UUID | None = None, timezone: str = Query("UTC", max_length=64)) -> dict:
    try:
        zone = ZoneInfo(timezone)
    except (ZoneInfoNotFoundError, ValueError, OSError) as exc:
        raise HTTPException(422, "Unknown time zone.") from exc
    db, wid = ctx.db, ctx.workspace_id
    where, start = _scope(ctx, days, file_id)
    first, last, events = db.execute(select(func.min(Event.ts), func.max(Event.ts), func.count()).where(*where)).one()

    attempts, failed, unnamed = db.execute(
        select(func.count(), func.count().filter(FAILED), func.count().filter(FAILED & Event.username.is_(None)))
        .where(*where, ATTEMPT)).one()
    entered: dict[str, dict] = {}
    for r in db.execute(SUCCESS_AFTER_FAILURES, {"ws": wid, "job": file_id, "start": start,
                                                 "minimum": SUSPECT_FAILURES}):
        entered[r.username] = {"src_ip": r.src_ip, "ts": r.ts, "failures": r.failures}
    # Accounts to check come first, so that a long list never cuts them off.
    rows = db.execute(
        select(Event.username, func.count().filter(FAILED).label("failed"), func.count().filter(~FAILED),
               func.count(Event.src_ip.distinct()).filter(FAILED), func.max(Event.ts).filter(FAILED),
               func.count().over())
        .where(*where, ATTEMPT, Event.username.is_not(None)).group_by(Event.username)
        .having(func.count().filter(FAILED) > 0)
        .order_by(case((Event.username.in_(list(entered)), 0), else_=1), text("failed DESC"), Event.username)
        .limit(100)).all()
    names = [r[0] for r in rows]
    top: dict[str, tuple[str, int]] = {}
    for user, ip, n in db.execute(
            select(Event.username, Event.src_ip, func.count().label("n"))
            .where(*where, ATTEMPT, FAILED, Event.username.in_(names), Event.src_ip.is_not(None))
            .group_by(Event.username, Event.src_ip).order_by(func.count().desc(), Event.src_ip)):
        top.setdefault(user, (ip, n))

    review = [Finding.workspace_id == wid, Finding.status == "new"]
    if first is not None:
        review += [Finding.window_end >= first, Finding.window_start <= last]
    if file_id:
        review.append(text(f"EXISTS (SELECT 1 {EVIDENCE_EVENTS} AND e.ingestion_id = :fjob)").bindparams(fjob=file_id))
    rank = case({s: i for i, s in enumerate(SEVERITY_ORDER)}, value=Finding.severity)
    new = dict(db.execute(select(Finding.severity, func.count()).where(*review).group_by(Finding.severity)).all()
               ) if events else {}
    findings = db.scalars(select(Finding).where(*review, rank >= 2)
                          .order_by(rank.desc(), Finding.window_start.desc()).limit(6)).all() if events else []
    sources = db.execute(
        select(Event.src_ip, func.count(), func.count(Event.username.distinct()))
        .where(*where, ATTEMPT, FAILED, Event.src_ip.is_not(None)).group_by(Event.src_ip)
        .order_by(func.count().desc(), Event.src_ip).limit(6)).all()
    # Compared only when the stored data covers the whole previous period.
    previous = None
    if start and event_range(db, wid)[0] <= start - timedelta(days=days) + bucket(timedelta(days=days)):
        previous = db.scalar(select(func.count()).where(
            Event.workspace_id == wid, ATTEMPT, FAILED, Event.ts > start - timedelta(days=days), Event.ts <= start))
    files, files_failed = db.execute(
        select(func.count(), func.count().filter(IngestionJob.status == "failed"))
        .where(IngestionJob.workspace_id == wid)).one()
    return {
        "trend": _trend(db, where, first, last) if events else {"bucket_minutes": 60, "points": []},
        "heatmap": _heatmap(db, where, zone),
        "sources": [{"src_ip": ip, "failed": n, "accounts": a} for ip, n, a in sources],
        "severity": [{"severity": s, "count": new.get(s, 0)} for s in reversed(SEVERITY_ORDER)],
        "previous_failed": previous, "files": files, "files_failed": files_failed,
        "range": {"start": first, "end": last}, "events": events,
        "attempts": attempts, "failed": failed, "failed_without_account": unnamed,
        "accounts_failed": rows[0][5] if rows else 0,
        "accounts_entered": len(entered),
        "accounts": [{"username": u, "failed": f, "succeeded": s, "addresses": a, "last_failure": at,
                      "top_address": top.get(u, (None, 0))[0], "top_address_failed": top.get(u, (None, 0))[1],
                      "entered_after_failures": entered.get(u)} for u, f, s, a, at, _ in rows],
        "to_review": sum(new.get(s, 0) for s in SEVERITY_ORDER[2:]),
        "findings": [FindingOut.model_validate(f) for f in findings],
        "open_incidents": db.scalar(select(func.count()).where(
            Incident.workspace_id == wid, Incident.status.not_in(("resolved", "false_positive")))),
    }


@router.get("/account")
def account(ctx: WsMember, username: str = Query(max_length=120), days: int = Query(7, ge=0, le=3650),
            file_id: uuid.UUID | None = None) -> dict:
    """Where and when one account failed to sign in, and which files say so."""
    db = ctx.db
    where, _ = _scope(ctx, days, file_id)
    where += [ATTEMPT, Event.username == username]
    first, last, failed, succeeded = db.execute(
        select(func.min(Event.ts).filter(FAILED), func.max(Event.ts).filter(FAILED), func.count().filter(FAILED),
               func.count().filter(~FAILED)).where(*where)).one()
    if not failed and not succeeded:
        raise HTTPException(404, "Not found.")
    addresses = db.execute(
        select(Event.src_ip, func.count().filter(FAILED), func.count().filter(~FAILED), func.min(Event.ts),
               func.max(Event.ts)).where(*where).group_by(Event.src_ip)
        .order_by(func.count().filter(FAILED).desc(), Event.src_ip).limit(20)).all()
    hour = func.date_trunc("hour", Event.ts)
    hours = db.execute(select(hour, func.count()).where(*where, FAILED).group_by(hour)
                       .order_by(func.count().desc(), hour).limit(5)).all()
    files = db.execute(
        select(IngestionJob.id, IngestionJob.filename, func.count())
        .join(Event, Event.ingestion_id == IngestionJob.id).where(*where, FAILED)
        .group_by(IngestionJob.id).order_by(func.count().desc()).limit(20)).all()
    return {
        "username": username, "failed": failed, "succeeded": succeeded, "first_failure": first, "last_failure": last,
        "addresses": [{"src_ip": ip, "failed": f, "succeeded": s, "first": a, "last": b}
                      for ip, f, s, a, b in addresses],
        "busiest_hours": [{"ts": t, "failed": n} for t, n in hours],
        "files": [{"id": i, "filename": name, "failed": n} for i, name, n in files],
    }


@router.get("/files")
def files(ctx: WsMember, page: int = Query(1, ge=1, le=10_000), page_size: int = Query(10, ge=1, le=100),
          q: str | None = Query(None, max_length=200), sort: Literal["newest", "failed"] = "newest") -> dict:
    """Imported files with what they contributed."""
    stats = (select(Event.ingestion_id.label("job"), func.count().filter(ATTEMPT & FAILED).label("failed"),
                    func.count(Event.username.distinct()).filter(ATTEMPT & FAILED).label("accounts"),
                    func.min(Event.ts).label("first"), func.max(Event.ts).label("last"))
             .where(Event.workspace_id == ctx.workspace_id).group_by(Event.ingestion_id).subquery())
    failed = func.coalesce(stats.c.failed, 0)
    query = (select(IngestionJob, User.full_name, failed, func.coalesce(stats.c.accounts, 0), stats.c.first,
                    stats.c.last, func.count().over())
             .outerjoin(stats, stats.c.job == IngestionJob.id).outerjoin(User, User.id == IngestionJob.uploaded_by)
             .where(IngestionJob.workspace_id == ctx.workspace_id))
    if q and (term := q.replace("\x00", "").strip()):
        query = query.where(IngestionJob.filename.ilike(like(term)))
    order = (failed.desc(), IngestionJob.created_at.desc()) if sort == "failed" else (IngestionJob.created_at.desc(),)
    rows = ctx.db.execute(query.order_by(*order).offset((page - 1) * page_size).limit(page_size)).all()
    return {"total": rows[0][6] if rows else 0, "page": page, "page_size": page_size, "items": [
        {"id": j.id, "filename": j.filename, "size_bytes": j.size_bytes, "status": j.status, "error": j.error,
         "uploaded_by": who, "created_at": j.created_at, "total_records": j.total_records, "accepted": j.accepted,
         "duplicates": j.duplicates, "invalid": j.invalid, "failed_logins": n, "accounts_failed": a,
         "first_event": lo, "last_event": hi} for j, who, n, a, lo, hi, _ in rows]}
