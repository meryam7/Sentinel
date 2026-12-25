import json
import uuid
from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, HTTPException, Query, Response
from sqlalchemy import case, delete, func, select
from sqlalchemy.orm import joinedload

from app.api.deps import Page, WsMember, like, paginate
from app.api.schemas import (
    EventOut,
    EvidenceIn,
    FindingOut,
    HistoryOut,
    IncidentDetail,
    IncidentIn,
    IncidentOut,
    IncidentPatch,
    NoteIn,
    NoteOut,
    Severity,
    Status,
)
from app.detection.rules import SEVERITY_ORDER
from app.models import (
    Event,
    Finding,
    Incident,
    IncidentEvent,
    IncidentHistory,
    IncidentNote,
    Organization,
    User,
    Workspace,
)
from app.services import incidents as svc
from app.services.notifications import notify
from app.services.realtime import publish
from app.services.reports import DISCLAIMER, incident_pdf

router = APIRouter(prefix="/orgs/{org_id}/workspaces/{workspace_id}/incidents", tags=["Incidents"])
PEOPLE = (joinedload(Incident.assignee), joinedload(Incident.creator))


def _load(ctx, incident_id: uuid.UUID, lock: bool = False) -> Incident:
    return ctx.get(Incident, incident_id, *(() if lock else PEOPLE), lock=lock)


def _detail(ctx, incident_id: uuid.UUID) -> IncidentDetail:
    db = ctx.db
    db.expire_all()
    incident = _load(ctx, incident_id)
    notes = db.scalars(select(IncidentNote).where(IncidentNote.incident_id == incident.id)
                       .options(joinedload(IncidentNote.author)).order_by(IncidentNote.created_at)).all()
    history = db.scalars(select(IncidentHistory).where(IncidentHistory.incident_id == incident.id)
                         .options(joinedload(IncidentHistory.actor)).order_by(IncidentHistory.id)).all()
    findings = db.scalars(select(Finding).where(Finding.incident_id == incident.id,
                                                Finding.workspace_id == ctx.workspace_id)
                          .order_by(Finding.window_start)).all()
    events = db.scalars(select(Event).join(IncidentEvent, IncidentEvent.event_id == Event.id)
                        .where(IncidentEvent.incident_id == incident.id, Event.workspace_id == ctx.workspace_id)
                        .order_by(Event.ts)).all()
    base = IncidentOut.model_validate(incident)
    return IncidentDetail(
        **base.model_dump(), description=incident.description, resolution=incident.resolution,
        creator=incident.creator, allowed_statuses=list(svc.TRANSITIONS[incident.status]),
        notes=[NoteOut.model_validate(n) for n in notes], history=[HistoryOut.model_validate(h) for h in history],
        findings=[FindingOut.model_validate(f) for f in findings], events=[EventOut.model_validate(e) for e in events])


def _notify_assignee(ctx, incident: Incident) -> None:
    if incident.assignee_id and incident.assignee_id != ctx.user.id:
        notify(ctx.db, ctx.org_id, incident.assignee_id, "assignment", f"INC-{incident.number} was assigned to you",
               incident.title, incident.severity, f"/w/{ctx.workspace_id}/incidents/{incident.id}")


def _saved(ctx, incident_id: uuid.UUID) -> IncidentDetail:
    ctx.db.commit()
    publish(ctx.org_id, "incidents", ctx.workspace_id, id=incident_id)
    publish(ctx.org_id, "notifications")
    return _detail(ctx, incident_id)


@router.get("")
def incidents(ctx: WsMember, page: int = Query(1, ge=1, le=10_000), page_size: int = Query(25, ge=1, le=100),
              status: Status | None = None, severity: Severity | None = None, assignee_id: uuid.UUID | None = None,
              q: str | None = Query(None, max_length=200),
              sort: Literal["newest", "severity"] = "newest") -> Page[IncidentOut]:
    query = select(Incident).where(Incident.workspace_id == ctx.workspace_id).options(joinedload(Incident.assignee))
    for column, value in ((Incident.status, status), (Incident.severity, severity),
                          (Incident.assignee_id, assignee_id)):
        if value is not None:
            query = query.where(column == value)
    if q and (term := q.replace("\x00", "").strip()):
        query = query.where(Incident.title.ilike(like(term)))
    order = (Incident.number.desc(),)
    if sort == "severity":
        order = (case({s: i for i, s in enumerate(SEVERITY_ORDER)}, value=Incident.severity).desc(), *order)
    return paginate(ctx.db, query, page, page_size, order, IncidentOut.model_validate)


@router.post("", status_code=201)
def create(body: IncidentIn, ctx: WsMember) -> IncidentDetail:
    svc.check_assignee(ctx.db, ctx.org_id, body.assignee_id)
    incident = Incident(org_id=ctx.org_id, workspace_id=ctx.workspace_id, number=svc.next_number(ctx.db, ctx.org_id),
                        created_by=ctx.user.id, **body.model_dump(exclude={"finding_ids", "event_ids"}))
    ctx.db.add(incident)
    ctx.db.flush()
    svc.log_change(ctx.db, incident, ctx.user.id, "created", None, incident.title)
    svc.attach(ctx.db, incident, ctx.user.id, body.finding_ids, body.event_ids)
    _notify_assignee(ctx, incident)
    ctx.audit("incident.created", "incident", incident.id, number=incident.number, severity=incident.severity)
    return _saved(ctx, incident.id)


@router.get("/{incident_id}")
def read(incident_id: uuid.UUID, ctx: WsMember) -> IncidentDetail:
    return _detail(ctx, incident_id)


@router.patch("/{incident_id}")
def change(incident_id: uuid.UUID, body: IncidentPatch, ctx: WsMember) -> IncidentDetail:
    incident = _load(ctx, incident_id, lock=True)
    changes = body.model_dump(exclude_unset=True)
    status, resolution = changes.pop("status", None), changes.pop("resolution", None)
    if resolution and not status:
        raise HTTPException(422, "A resolution is recorded together with a closing status.")
    changed = []
    for field, value in changes.items():
        if value is None and field != "assignee_id":
            continue
        old = getattr(incident, field)
        if old == value:
            continue
        if field == "assignee_id":
            svc.check_assignee(ctx.db, ctx.org_id, value)
            names = [ctx.db.get(User, u).full_name if u else None for u in (old, value)]
            svc.log_change(ctx.db, incident, ctx.user.id, "assignee", *names)
        else:
            svc.log_change(ctx.db, incident, ctx.user.id, field, old, value)
        setattr(incident, field, value)
        changed.append(field)
        if field == "assignee_id":
            _notify_assignee(ctx, incident)
    if status and status != incident.status:
        svc.change_status(ctx.db, incident, ctx.user.id, status, resolution)
        changed.append("status")
    if changed:
        ctx.audit("incident.updated", "incident", incident.id, number=incident.number, fields=changed,
                  status=incident.status)
    return _saved(ctx, incident_id)


@router.post("/{incident_id}/notes", status_code=201)
def add_note(incident_id: uuid.UUID, body: NoteIn, ctx: WsMember) -> IncidentDetail:
    incident = _load(ctx, incident_id, lock=True)
    ctx.db.add(IncidentNote(incident_id=incident.id, author_id=ctx.user.id, body=body.body))
    incident.updated_at = func.now()
    ctx.audit("incident.note_added", "incident", incident.id, number=incident.number)
    return _saved(ctx, incident_id)


@router.post("/{incident_id}/evidence")
def add_evidence(incident_id: uuid.UUID, body: EvidenceIn, ctx: WsMember) -> IncidentDetail:
    incident = _load(ctx, incident_id, lock=True)
    svc.attach(ctx.db, incident, ctx.user.id, body.finding_ids, body.event_ids)
    ctx.audit("incident.evidence_added", "incident", incident.id, findings=len(body.finding_ids),
              events=len(body.event_ids))
    return _saved(ctx, incident_id)


@router.delete("/{incident_id}/findings/{finding_id}")
def detach_finding(incident_id: uuid.UUID, finding_id: uuid.UUID, ctx: WsMember) -> IncidentDetail:
    incident = _load(ctx, incident_id, lock=True)
    finding = ctx.get(Finding, finding_id, lock=True)
    if finding.incident_id != incident.id:
        raise HTTPException(404, "Not found.")
    finding.incident_id = None
    svc.log_change(ctx.db, incident, ctx.user.id, "evidence_removed", f"Finding: {finding.title}", None)
    ctx.audit("incident.evidence_removed", "incident", incident.id, finding=str(finding_id))
    return _saved(ctx, incident_id)


@router.delete("/{incident_id}/events/{event_id}")
def detach_event(incident_id: uuid.UUID, event_id: int, ctx: WsMember) -> IncidentDetail:
    incident = _load(ctx, incident_id, lock=True)
    removed = ctx.db.execute(delete(IncidentEvent).where(IncidentEvent.incident_id == incident.id,
                                                         IncidentEvent.event_id == event_id)).rowcount
    if not removed:
        raise HTTPException(404, "Not found.")
    svc.log_change(ctx.db, incident, ctx.user.id, "evidence_removed", f"Event {event_id}", None)
    ctx.audit("incident.evidence_removed", "incident", incident.id, event=event_id)
    return _saved(ctx, incident_id)


@router.get("/{incident_id}/report")
def report(incident_id: uuid.UUID, ctx: WsMember, format: Literal["pdf", "json"] = "pdf") -> Response:
    detail = _detail(ctx, incident_id)
    org, workspace = ctx.db.get(Organization, ctx.org_id), ctx.db.get(Workspace, ctx.workspace_id)
    ctx.audit("incident.exported", "incident", incident_id, number=detail.number, format=format)
    ctx.db.commit()
    if format == "json":
        content = json.dumps({"generated_at": datetime.now(UTC).isoformat(), "organization": org.name,
                              "workspace": workspace.name, "notice": DISCLAIMER,
                              "incident": detail.model_dump(mode="json", exclude={"allowed_statuses"})}, indent=2)
        media = "application/json"
    else:
        content, media = incident_pdf(detail, org.name, workspace.name, ctx.user.full_name), "application/pdf"
    return Response(content, media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="INC-{detail.number}.{format}"'})
