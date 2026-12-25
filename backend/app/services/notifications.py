import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection.rules import SEVERITY_ORDER
from app.models import Finding, Membership, Notification, Organization, User

DEFAULT_ORG_SETTINGS = {"alert_min_severity": "medium", "alert_min_findings": 1}
DEFAULT_USER_SETTINGS = {"theme": "system", "notify_min_severity": "low", "timezone": "local"}


def notify(db: Session, org_id: uuid.UUID, user_id: uuid.UUID, kind: str, title: str, body: str = "",
           severity: str = "info", link: str | None = None) -> None:
    db.add(Notification(org_id=org_id, user_id=user_id, kind=kind, title=title[:200], body=body[:1000],
                        severity=severity, link=link))


def alert_on_findings(db: Session, org_id: uuid.UUID, workspace_id: uuid.UUID, findings: list[Finding]) -> int:
    """One summary per detection run, so a large import cannot flood the inbox."""
    policy = DEFAULT_ORG_SETTINGS | (db.get(Organization, org_id).settings or {})
    minimum = SEVERITY_ORDER.index(policy["alert_min_severity"])
    relevant = [f for f in findings if SEVERITY_ORDER.index(f.severity) >= minimum]
    if not relevant or len(relevant) < policy["alert_min_findings"]:
        return 0
    top = max(relevant, key=lambda f: SEVERITY_ORDER.index(f.severity))
    counts = [(s, sum(f.severity == s for f in relevant)) for s in reversed(SEVERITY_ORDER)]
    plural = "" if len(relevant) == 1 else "s"
    verb = "needs" if len(relevant) == 1 else "need"
    members = db.execute(select(User).join(Membership, Membership.user_id == User.id)
                         .where(Membership.org_id == org_id, User.is_active)).scalars().all()
    sent = 0
    for user in members:
        own = (DEFAULT_USER_SETTINGS | (user.settings or {}))["notify_min_severity"]
        if SEVERITY_ORDER.index(top.severity) < SEVERITY_ORDER.index(own):
            continue
        notify(db, org_id, user.id, "findings", f"{len(relevant)} new finding{plural} {verb} review",
               ", ".join(f"{n} {s}" for s, n in counts if n) + f". Highest: {top.title}", top.severity,
               f"/w/{workspace_id}/findings")
        sent += 1
    return sent
