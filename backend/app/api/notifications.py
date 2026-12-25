import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, HTTPException, Query
from sqlalchemy import func, select, update

from app.api.deps import Member
from app.api.schemas import NotificationOut
from app.models import Notification

router = APIRouter(prefix="/orgs/{org_id}/notifications", tags=["Notifications"])


def _mine(ctx):
    return Notification.org_id == ctx.org_id, Notification.user_id == ctx.user.id


@router.get("")
def notifications(ctx: Member, limit: int = Query(30, ge=1, le=100)) -> dict:
    rows = ctx.db.scalars(select(Notification).where(*_mine(ctx)).order_by(Notification.created_at.desc())
                          .limit(limit)).all()
    unread = ctx.db.scalar(select(func.count()).where(*_mine(ctx), Notification.read_at.is_(None)))
    return {"items": [NotificationOut.model_validate(r) for r in rows], "unread": unread}


@router.post("/read-all", status_code=204)
def read_all(ctx: Member) -> None:
    ctx.db.execute(update(Notification).where(*_mine(ctx), Notification.read_at.is_(None))
                   .values(read_at=datetime.now(UTC)))
    ctx.db.commit()


@router.post("/{notification_id}/read", status_code=204)
def read(notification_id: uuid.UUID, ctx: Member) -> None:
    row = ctx.db.scalar(select(Notification).where(*_mine(ctx), Notification.id == notification_id))
    if row is None:
        raise HTTPException(404, "Not found.")
    row.read_at = row.read_at or datetime.now(UTC)
    ctx.db.commit()
