import uuid

from sqlalchemy.orm import Session

from app.models import AuditLog, User


def record(db: Session, action: str, *, org_id: uuid.UUID | None = None, user: User | None = None,
           target_type: str | None = None, target_id: object = None, ip: str | None = None,
           email: str | None = None, **detail) -> None:
    """Adds an entry to the caller's transaction: the change and its audit record commit together."""
    db.add(AuditLog(org_id=org_id, user_id=user.id if user else None, actor_email=user.email if user else email,
                    action=action, target_type=target_type, target_id=str(target_id) if target_id else None,
                    ip=ip, detail=detail))
