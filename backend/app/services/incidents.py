from datetime import UTC, datetime

from fastapi import HTTPException
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.models import Event, Finding, Incident, IncidentEvent, IncidentHistory, Membership, Organization

TRANSITIONS: dict[str, tuple[str, ...]] = {
    "new": ("investigating", "confirmed", "false_positive"),
    "investigating": ("confirmed", "false_positive", "resolved"),
    "confirmed": ("investigating", "resolved"),
    "false_positive": ("investigating",),
    "resolved": ("investigating",),
}
CLOSED = ("resolved", "false_positive")


def next_number(db: Session, org_id) -> int:
    """The row lock taken by UPDATE keeps numbers unique without gaps on success."""
    return db.scalar(update(Organization).where(Organization.id == org_id)
                     .values(incident_counter=Organization.incident_counter + 1)
                     .returning(Organization.incident_counter))


def log_change(db: Session, incident: Incident, actor_id, field: str, old, new) -> None:
    db.add(IncidentHistory(incident_id=incident.id, actor_id=actor_id, field=field,
                           old_value=None if old is None else str(old), new_value=None if new is None else str(new)))


def check_assignee(db: Session, org_id, user_id) -> None:
    if user_id and not db.scalar(select(Membership.id).where(Membership.org_id == org_id,
                                                             Membership.user_id == user_id)):
        raise HTTPException(422, "The assignee must be a member of this organization.")


def change_status(db: Session, incident: Incident, actor_id, status: str, resolution: str | None) -> None:
    if status == incident.status:
        return
    if status not in TRANSITIONS[incident.status]:
        raise HTTPException(409, f"An incident cannot go from {incident.status.replace('_', ' ')} to "
                                 f"{status.replace('_', ' ')}.")
    if status in CLOSED:
        if not resolution:
            raise HTTPException(422, "Explain the outcome before closing the incident.")
        log_change(db, incident, actor_id, "resolution", incident.resolution, resolution)
        incident.resolution, incident.resolved_at = resolution, datetime.now(UTC)
    else:
        incident.resolved_at = None  # the earlier resolution stays in the history
    log_change(db, incident, actor_id, "status", incident.status, status)
    incident.status = status


def attach(db: Session, incident: Incident, actor_id, finding_ids: list, event_ids: list[int]) -> None:
    """Links evidence. Everything must belong to the incident's workspace."""
    findings = db.scalars(select(Finding).where(Finding.id.in_(finding_ids),
                                                Finding.workspace_id == incident.workspace_id).with_for_update()).all()
    if len(findings) != len(set(finding_ids)):
        raise HTTPException(422, "Some findings do not exist in this workspace.")
    for f in findings:
        if f.incident_id and f.incident_id != incident.id:
            raise HTTPException(409, f"“{f.title}” already belongs to another incident.")
        if f.incident_id is None:
            f.incident_id = incident.id
            if f.status == "new":
                f.status = "investigating"
            log_change(db, incident, actor_id, "evidence_added", None, f"Finding: {f.title}")
    wanted = set(event_ids)
    known = set(db.scalars(select(Event.id).where(Event.id.in_(wanted),
                                                  Event.workspace_id == incident.workspace_id)).all())
    if known != wanted:
        raise HTTPException(422, "Some events do not exist in this workspace.")
    present = set(db.scalars(select(IncidentEvent.event_id).where(IncidentEvent.incident_id == incident.id)).all())
    fresh = sorted(wanted - present)
    db.add_all(IncidentEvent(incident_id=incident.id, event_id=i, added_by=actor_id) for i in fresh)
    if fresh:
        log_change(db, incident, actor_id, "evidence_added", None,
                   f"{len(fresh)} event{'' if len(fresh) == 1 else 's'}")
