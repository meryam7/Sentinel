import uuid
from dataclasses import dataclass
from typing import Annotated

import jwt
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.ratelimit import client_ip, hit
from app.core.security import decode_access_token
from app.db import get_db
from app.models import Membership, User, Workspace
from app.services import audit

DB = Annotated[Session, Depends(get_db)]
_bearer = HTTPBearer(auto_error=False)


def user_from_token(db: Session, token: str) -> User | None:
    try:
        claims = decode_access_token(token)
        user = db.get(User, uuid.UUID(claims["sub"]))
    except (jwt.PyJWTError, ValueError):
        return None
    if user is None or not user.is_active or user.token_version != claims["ver"]:
        return None
    return user


def current_user(db: DB, credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)]) -> User:
    user = user_from_token(db, credentials.credentials) if credentials else None
    if user is None:
        raise HTTPException(401, "Sign in to continue.", headers={"WWW-Authenticate": "Bearer"})
    hit("api", str(user.id), get_settings().api_rate_per_minute, 60)
    return user


CurrentUser = Annotated[User, Depends(current_user)]


@dataclass
class OrgContext:
    """Proof that the caller belongs to the organization. Handlers take org_id from here only."""

    db: Session
    user: User
    org_id: uuid.UUID
    role: str
    ip: str

    def audit(self, action: str, target_type: str | None = None, target_id: object = None, **detail) -> None:
        audit.record(self.db, action, org_id=self.org_id, user=self.user, target_type=target_type,
                     target_id=target_id, ip=self.ip, **detail)


@dataclass
class WorkspaceContext(OrgContext):
    workspace_id: uuid.UUID

    def get(self, model, object_id, *options, lock: bool = False):
        """Fetches a row of this workspace. Rows of other tenants look the same as missing ones."""
        query = select(model).where(model.id == object_id, model.org_id == self.org_id,
                                    model.workspace_id == self.workspace_id).options(*options)
        row = self.db.scalar(query.with_for_update() if lock else query)
        if row is None:
            raise HTTPException(404, "Not found.")
        return row


def org_member(org_id: uuid.UUID, db: DB, user: CurrentUser, request: Request) -> OrgContext:
    role = db.scalar(select(Membership.role).where(Membership.org_id == org_id, Membership.user_id == user.id))
    if role is None:
        raise HTTPException(404, "Not found.")  # 403 would confirm that the organization exists
    return OrgContext(db, user, org_id, role, client_ip(request))


def org_admin(ctx: Annotated[OrgContext, Depends(org_member)]) -> OrgContext:
    if ctx.role != "admin":
        raise HTTPException(403, "Only administrators can do this.")
    return ctx


def workspace_member(workspace_id: uuid.UUID, ctx: Annotated[OrgContext, Depends(org_member)]) -> WorkspaceContext:
    if not ctx.db.scalar(select(Workspace.id).where(Workspace.id == workspace_id, Workspace.org_id == ctx.org_id)):
        raise HTTPException(404, "Not found.")
    return WorkspaceContext(ctx.db, ctx.user, ctx.org_id, ctx.role, ctx.ip, workspace_id)


def workspace_admin(ctx: Annotated[WorkspaceContext, Depends(workspace_member)]) -> WorkspaceContext:
    if ctx.role != "admin":
        raise HTTPException(403, "Only administrators can do this.")
    return ctx


Member = Annotated[OrgContext, Depends(org_member)]
Admin = Annotated[OrgContext, Depends(org_admin)]
WsMember = Annotated[WorkspaceContext, Depends(workspace_member)]
WsAdmin = Annotated[WorkspaceContext, Depends(workspace_admin)]


class Page[T](BaseModel):
    items: list[T]
    total: int
    page: int
    page_size: int


def paginate(db: Session, query, page: int, page_size: int, order, build) -> dict:
    total = db.scalar(select(func.count()).select_from(query.order_by(None).subquery()))
    rows = db.scalars(query.order_by(*order).offset((page - 1) * page_size).limit(page_size)).all()
    return {"items": [build(r) for r in rows], "total": total, "page": page, "page_size": page_size}


def like(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"
