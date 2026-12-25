import hashlib
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from typing import Annotated, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import APIRouter, File, Form, HTTPException, Query, UploadFile
from pydantic import ValidationError
from sqlalchemy import delete, or_, select, text

from app.api.deps import Page, WsAdmin, WsMember, like, paginate
from app.api.overview import EVIDENCE_EVENTS
from app.api.schemas import EventOut, FieldMappingIn, IngestionOut, Status, StatusIn
from app.core.config import get_settings
from app.core.ratelimit import hit
from app.detection.engine import lock_workspace
from app.ingestion import mapping as mapping_
from app.ingestion.normalize import clean, parse_ip
from app.ingestion.parsers import EXTENSIONS, FileError
from app.ingestion.service import upload_path
from app.models import Event, IngestionJob, Organization
from app.services.realtime import publish
from app.tasks import enqueue, ingest, rescan

router = APIRouter(prefix="/orgs/{org_id}/workspaces/{workspace_id}", tags=["Ingestion and events"])
Format = Literal["auto", "csv", "json", "excel", "access", "auth", "firewall", "application"]


def _name(file: UploadFile) -> str:
    name = clean(Path((file.filename or "").replace("\\", "/")).name, 255) or "upload"
    if Path(name).suffix.lower() not in EXTENSIONS:
        raise HTTPException(415, f"Unsupported file type. Use one of: {', '.join(sorted(EXTENSIONS))}.")
    return name


def _store(file: UploadFile, path: Path) -> tuple[int, str]:
    """Writes the upload to its own random path and returns its size and hash."""
    s = get_settings()
    path.parent.mkdir(parents=True, exist_ok=True)
    digest, size = hashlib.sha256(), 0
    with path.open("xb") as out:
        while chunk := file.file.read(1024 * 1024):
            size += len(chunk)
            if size > s.max_upload_bytes:
                raise HTTPException(413, f"The file is larger than {s.max_upload_mb} MB.")
            digest.update(chunk)
            out.write(chunk)
    if size == 0:
        raise HTTPException(422, "The file is empty.")
    return size, digest.hexdigest()


def _saved_mappings(settings: dict | None) -> list[dict]:
    return (settings or {}).get("field_mappings", [])


@router.post("/ingestions/preview")
def preview(ctx: WsMember, file: Annotated[UploadFile, File()], format: Annotated[Format, Form()] = "auto") -> dict:
    """Reads the column names and proposes a field for each. Nothing is imported and the file is deleted again."""
    s = get_settings()
    hit("preview", str(ctx.org_id), s.upload_rate_per_hour * 2, 3600)
    _name(file)
    path = upload_path(uuid.uuid4())
    try:
        _store(file, path)
        table = mapping_.read_table(path, format, s.max_line_length)
        if table is None:
            return {"structured": False}
        return mapping_.suggest(table, _saved_mappings(ctx.db.get(Organization, ctx.org_id).settings))
    except FileError as exc:
        raise HTTPException(422, str(exc)) from exc
    finally:
        path.unlink(missing_ok=True)


@router.post("/ingestions", status_code=202)
def upload(ctx: WsMember, file: Annotated[UploadFile, File()], format: Annotated[Format, Form()] = "auto",
           timezone: Annotated[str, Form(max_length=64)] = "UTC",
           mapping: Annotated[str | None, Form(max_length=60_000, description=(
               'Optional JSON: {"columns": {"Employee Name": "username"}, "date_order": "day", "time_column": null}'
           ))] = None,
           remember: Annotated[bool, Form(description="Keep the mapping for later files of this organization")] = False,
           ) -> IngestionOut:
    """Accepts a log file and processes it in the background. Files are parsed as text and then deleted."""
    s = get_settings()
    hit("upload", str(ctx.org_id), s.upload_rate_per_hour, 3600)
    name = _name(file)
    try:
        ZoneInfo(timezone)
    except (ZoneInfoNotFoundError, ValueError, OSError) as exc:
        raise HTTPException(422, "Unknown timezone. Use an IANA name such as Europe/Paris.") from exc
    try:
        chosen = FieldMappingIn.model_validate_json(mapping) if mapping else None
    except ValidationError as exc:
        raise HTTPException(422, "The field mapping is not valid.") from exc
    job_id = uuid.uuid4()
    path = upload_path(job_id)
    try:
        size, sha256 = _store(file, path)
        job = IngestionJob(id=job_id, org_id=ctx.org_id, workspace_id=ctx.workspace_id, uploaded_by=ctx.user.id,
                           filename=name, size_bytes=size, sha256=sha256, requested_format=format, timezone=timezone)
        if chosen:
            table = mapping_.read_table(path, format, s.max_line_length)
            checked = mapping_.check(table, chosen.columns, chosen.date_order, chosen.time_column)
            job.detected_format, job.report = table.format, {"mapping": checked}
            if remember:
                org = ctx.db.get(Organization, ctx.org_id, with_for_update=True)
                org.settings = (org.settings or {}) | {
                    "field_mappings": mapping_.remember(_saved_mappings(org.settings), table, checked)}
        ctx.db.add(job)
        detail = {"mapped_fields": sorted(checked["columns"].values()), "mapping_saved": remember} if chosen else {}
        ctx.audit("ingestion.uploaded", "ingestion", job_id, filename=name, size=size, sha256=job.sha256, **detail)
        ctx.db.commit()
        enqueue(ingest, str(job_id))
    except (FileError, mapping_.MappingError) as exc:
        path.unlink(missing_ok=True)
        raise HTTPException(422, str(exc)) from exc
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return IngestionOut.model_validate(job)


@router.get("/ingestions")
def ingestions(ctx: WsMember, page: int = Query(1, ge=1, le=10_000),
               page_size: int = Query(20, ge=1, le=100)) -> Page[IngestionOut]:
    query = select(IngestionJob).where(IngestionJob.workspace_id == ctx.workspace_id)
    return paginate(ctx.db, query, page, page_size, (IngestionJob.created_at.desc(),), IngestionOut.model_validate)


@router.get("/ingestions/{job_id}")
def ingestion(job_id: uuid.UUID, ctx: WsMember) -> IngestionOut:
    return IngestionOut.model_validate(ctx.get(IngestionJob, job_id))


EVIDENCE_IN_USE = text(f"""
    SELECT EXISTS (SELECT 1 FROM incident_events i JOIN events e ON e.id = i.event_id WHERE e.ingestion_id = :job)
        OR EXISTS (SELECT 1 FROM findings WHERE findings.workspace_id = :ws AND findings.incident_id IS NOT NULL
                   AND EXISTS (SELECT 1 {EVIDENCE_EVENTS} AND e.ingestion_id = :job))
""")  # noqa: S608 - built from constants only
# Findings nobody has reviewed are only useful while their events exist. Reviewed ones are kept as a record.
ORPHAN_FINDINGS = text(f"""
    DELETE FROM findings WHERE findings.workspace_id = :ws AND findings.status = 'new'
        AND findings.incident_id IS NULL AND NOT EXISTS (SELECT 1 {EVIDENCE_EVENTS})
""")  # noqa: S608 - built from constants only
ORPHAN_SCORES = text("""
    DELETE FROM anomaly_scores s USING ml_models m WHERE m.id = s.model_id AND s.workspace_id = :ws
        AND NOT EXISTS (SELECT 1 FROM events e WHERE e.workspace_id = s.workspace_id AND e.src_ip = s.src_ip
            AND e.ts >= s.window_start
            AND e.ts < s.window_start + make_interval(mins => CAST(m.params->>'window_minutes' AS int)))
""")


@router.delete("/ingestions/{job_id}")
def delete_file(job_id: uuid.UUID, ctx: WsAdmin) -> dict:
    """Deletes an import with its events, and unreviewed findings that lose all of their evidence."""
    lock_workspace(ctx.db, ctx.workspace_id)
    job = ctx.get(IngestionJob, job_id, lock=True)
    if job.status not in ("completed", "failed"):
        raise HTTPException(409, "This file is still being processed.")
    scope = {"ws": ctx.workspace_id, "job": job_id}
    if ctx.db.scalar(EVIDENCE_IN_USE, scope):
        raise HTTPException(409, "Events from this file are evidence in an incident. Remove them there first.")
    events = ctx.db.execute(delete(Event).where(Event.ingestion_id == job_id,
                                                Event.workspace_id == ctx.workspace_id)).rowcount
    findings = ctx.db.execute(ORPHAN_FINDINGS, {"ws": ctx.workspace_id}).rowcount if events else 0
    if events:
        ctx.db.execute(ORPHAN_SCORES, {"ws": ctx.workspace_id})
    ctx.audit("ingestion.deleted", "ingestion", job_id, filename=job.filename, events=events, findings=findings)
    ctx.db.delete(job)
    ctx.db.commit()
    publish(ctx.org_id, "ingestion", ctx.workspace_id, id=job_id, status="deleted")
    return {"events": events, "findings": findings}


@router.post("/detections/run", status_code=202)
def run_detection(ctx: WsAdmin) -> dict:
    """Applies the current rules and the active model to all stored events."""
    hit("rescan", str(ctx.org_id), 10, 600)
    ctx.audit("detection.rescan", "workspace", ctx.workspace_id)
    ctx.db.commit()
    enqueue(rescan, str(ctx.org_id), str(ctx.workspace_id))
    return {"status": "queued"}


@router.get("/events")
def events(ctx: WsMember, page: int = Query(1, ge=1, le=2000), page_size: int = Query(50, ge=1, le=200),
           start: datetime | None = None, end: datetime | None = None,
           category: Literal["authentication", "web", "firewall", "application", "system"] | None = None,
           outcome: Literal["success", "failure", "unknown"] | None = None, status: Status | None = None,
           src_ip: str | None = Query(None, max_length=45), username: str | None = Query(None, max_length=120),
           q: str | None = Query(None, max_length=200, description="Searches message, path, action and host"),
           ingestion_id: uuid.UUID | None = None, sort: Literal["newest", "oldest"] = "newest") -> Page[EventOut]:
    query = select(Event).where(Event.workspace_id == ctx.workspace_id)
    if start:
        query = query.where(Event.ts >= start)
    if end:
        query = query.where(Event.ts <= end)
    if src_ip:
        if not (ip := parse_ip(src_ip)):
            raise HTTPException(422, "Enter a complete IP address.")
        query = query.where(Event.src_ip == ip)
    for column, value in ((Event.category, category), (Event.outcome, outcome), (Event.status, status),
                          (Event.username, username), (Event.ingestion_id, ingestion_id)):
        if value is not None:
            query = query.where(column == value)
    if q and (term := q.replace("\x00", "").strip()):
        pattern = like(term)
        query = query.where(or_(*(c.ilike(pattern) for c in (Event.message, Event.path, Event.action, Event.host))))
    order = (Event.ts.desc(), Event.id.desc()) if sort == "newest" else (Event.ts, Event.id)
    return paginate(ctx.db, query, page, page_size, order, EventOut.model_validate)


@router.patch("/events/{event_id}")
def mark_event(event_id: int, body: StatusIn, ctx: WsMember) -> EventOut:
    event = ctx.get(Event, event_id, lock=True)
    if event.status != body.status:
        ctx.audit("event.status_changed", "event", event.id, old=event.status, new=body.status)
        event.status = body.status
    ctx.db.commit()
    return EventOut.model_validate(event)


@router.get("/events/around/{event_id}")
def around(event_id: int, ctx: WsMember, minutes: int = Query(5, ge=1, le=60)) -> list[EventOut]:
    """Events from the same source address shortly before and after one event."""
    event = ctx.get(Event, event_id)
    if not event.src_ip:
        return []
    rows = ctx.db.scalars(select(Event).where(
        Event.workspace_id == ctx.workspace_id, Event.src_ip == event.src_ip,
        Event.ts.between(event.ts - timedelta(minutes=minutes), event.ts + timedelta(minutes=minutes)))
        .order_by(Event.ts).limit(100))
    return [EventOut.model_validate(r) for r in rows]
