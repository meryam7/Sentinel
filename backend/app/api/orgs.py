import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from app.api.deps import DB, Admin, CurrentUser, Member, Page, like, paginate
from app.api.schemas import (
    AuditOut,
    InvitationCreated,
    InvitationIn,
    InvitationOut,
    MemberOut,
    NewOrgIn,
    OrgIn,
    OrgOut,
    OrgSettings,
    RoleIn,
    WorkspaceIn,
    WorkspaceOut,
)
from app.core.ratelimit import client_ip
from app.core.security import hash_token, new_opaque_token
from app.models import AuditLog, Invitation, Membership, Organization, User, Workspace
from app.services import audit
from app.services.orgs import create_organization

router = APIRouter(prefix="/orgs", tags=["Organizations"])


def _org(org: Organization) -> OrgOut:
    return OrgOut(id=org.id, name=org.name, settings=OrgSettings(
        **{k: v for k, v in (org.settings or {}).items() if k in OrgSettings.model_fields}))


@router.post("", status_code=201)
def create(body: NewOrgIn, user: CurrentUser, request: Request, db: DB) -> OrgOut:
    org = create_organization(db, body.name, user)
    audit.record(db, "organization.created", org_id=org.id, user=user, target_type="organization", target_id=org.id,
                 ip=client_ip(request))
    db.commit()
    return _org(org)


@router.get("/{org_id}")
def read(ctx: Member) -> OrgOut:
    return _org(ctx.db.get(Organization, ctx.org_id))


@router.patch("/{org_id}")
def change(body: OrgIn, ctx: Admin) -> OrgOut:
    org = ctx.db.get(Organization, ctx.org_id)
    if body.name:
        org.name = body.name
    if body.settings:
        # Other entries, such as saved field mappings, are kept.
        org.settings = (org.settings or {}) | body.settings.model_dump()
    ctx.audit("organization.updated", "organization", org.id, **body.model_dump(exclude_none=True))
    ctx.db.commit()
    return _org(org)


# --- workspaces ---


@router.post("/{org_id}/workspaces", status_code=201)
def create_workspace(body: WorkspaceIn, ctx: Admin) -> WorkspaceOut:
    workspace = Workspace(org_id=ctx.org_id, name=body.name, description=body.description)
    ctx.db.add(workspace)
    _flush_unique(ctx.db, "A workspace with this name already exists.")
    ctx.audit("workspace.created", "workspace", workspace.id, name=body.name)
    ctx.db.commit()
    return WorkspaceOut.model_validate(workspace)


def _workspace(ctx, workspace_id: uuid.UUID) -> Workspace:
    row = ctx.db.scalar(select(Workspace).where(Workspace.id == workspace_id, Workspace.org_id == ctx.org_id))
    if row is None:
        raise HTTPException(404, "Not found.")
    return row


def _flush_unique(db, message: str) -> None:
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(409, message) from exc


@router.patch("/{org_id}/workspaces/{workspace_id}")
def change_workspace(workspace_id: uuid.UUID, body: WorkspaceIn, ctx: Admin) -> WorkspaceOut:
    workspace = _workspace(ctx, workspace_id)
    workspace.name, workspace.description = body.name, body.description
    _flush_unique(ctx.db, "A workspace with this name already exists.")
    ctx.audit("workspace.updated", "workspace", workspace_id, name=body.name)
    ctx.db.commit()
    return WorkspaceOut.model_validate(workspace)


@router.delete("/{org_id}/workspaces/{workspace_id}", status_code=204)
def delete_workspace(workspace_id: uuid.UUID, ctx: Admin, confirm: str = Query(max_length=80)) -> None:
    """Deletes a workspace with all of its events, findings, incidents and models."""
    workspace = _workspace(ctx, workspace_id)
    if confirm != workspace.name:
        raise HTTPException(400, "Type the workspace name to confirm.")
    if ctx.db.scalar(select(func.count()).where(Workspace.org_id == ctx.org_id)) == 1:
        raise HTTPException(409, "An organization needs at least one workspace.")
    ctx.audit("workspace.deleted", "workspace", workspace_id, name=workspace.name)
    ctx.db.delete(workspace)
    ctx.db.commit()


# --- members ---


@router.get("/{org_id}/members")
def members(ctx: Member) -> list[MemberOut]:
    rows = ctx.db.execute(select(Membership, User).join(User, User.id == Membership.user_id)
                          .where(Membership.org_id == ctx.org_id).order_by(User.full_name))
    return [MemberOut(user_id=u.id, email=u.email, full_name=u.full_name, role=m.role, joined_at=m.created_at)
            for m, u in rows]


def _membership(ctx, user_id: uuid.UUID) -> Membership:
    # Locking every admin row stops two concurrent demotions from leaving no administrator.
    admins = ctx.db.scalars(select(Membership).where(Membership.org_id == ctx.org_id, Membership.role == "admin")
                            .order_by(Membership.id).with_for_update()).all()
    row = ctx.db.scalar(select(Membership).where(Membership.org_id == ctx.org_id, Membership.user_id == user_id))
    if row is None:
        raise HTTPException(404, "Not found.")
    if row.role == "admin" and len(admins) == 1:
        raise HTTPException(409, "An organization needs at least one administrator.")
    return row


@router.patch("/{org_id}/members/{user_id}", status_code=204)
def change_role(user_id: uuid.UUID, body: RoleIn, ctx: Admin) -> None:
    row = _membership(ctx, user_id)
    ctx.audit("member.role_changed", "user", user_id, old=row.role, new=body.role)
    row.role = body.role
    ctx.db.commit()


@router.delete("/{org_id}/members/{user_id}", status_code=204)
def remove_member(user_id: uuid.UUID, ctx: Admin) -> None:
    row = _membership(ctx, user_id)
    ctx.audit("member.removed", "user", user_id)
    ctx.db.delete(row)
    ctx.db.commit()


# --- invitations ---


@router.get("/{org_id}/invitations")
def invitations(ctx: Admin) -> list[InvitationOut]:
    rows = ctx.db.scalars(select(Invitation).where(Invitation.org_id == ctx.org_id, Invitation.accepted_at.is_(None))
                          .order_by(Invitation.created_at.desc()).limit(100))
    return [InvitationOut.model_validate(r) for r in rows]


@router.post("/{org_id}/invitations", status_code=201)
def invite(body: InvitationIn, ctx: Admin) -> InvitationCreated:
    """Creates a one-time invitation. Sentinel sends no e-mail: share the link yourself."""
    email = body.email.lower()
    if ctx.db.scalar(select(Membership.id).join(User, User.id == Membership.user_id)
                     .where(Membership.org_id == ctx.org_id, User.email == email)):
        raise HTTPException(409, "This person is already a member.")
    token, digest = new_opaque_token()
    row = Invitation(org_id=ctx.org_id, email=email, role=body.role, token_hash=digest, created_by=ctx.user.id,
                     expires_at=datetime.now(UTC) + timedelta(days=7))
    ctx.db.add(row)
    ctx.db.flush()
    ctx.audit("invitation.created", "invitation", row.id, email=email, role=body.role)
    ctx.db.commit()
    return InvitationCreated(**InvitationOut.model_validate(row).model_dump(), token=token)


@router.delete("/{org_id}/invitations/{invitation_id}", status_code=204)
def revoke_invitation(invitation_id: uuid.UUID, ctx: Admin) -> None:
    row = ctx.db.scalar(select(Invitation).where(Invitation.id == invitation_id, Invitation.org_id == ctx.org_id))
    if row is None:
        raise HTTPException(404, "Not found.")
    ctx.audit("invitation.revoked", "invitation", row.id, email=row.email)
    ctx.db.delete(row)
    ctx.db.commit()


invitation_router = APIRouter(prefix="/invitations", tags=["Organizations"])


@invitation_router.post("/{token}/accept", status_code=204)
def accept(token: str, user: CurrentUser, request: Request, db: DB) -> None:
    """Joins an organization with an existing account."""
    row = db.scalar(select(Invitation).where(
        Invitation.token_hash == hash_token(token), Invitation.accepted_at.is_(None),
        Invitation.expires_at > datetime.now(UTC)).with_for_update())
    if row is None or row.email != user.email:
        raise HTTPException(400, "This invitation is not valid for this account, or it has expired.")
    row.accepted_at = datetime.now(UTC)
    if not db.scalar(select(Membership.id).where(Membership.org_id == row.org_id, Membership.user_id == user.id)):
        db.add(Membership(user_id=user.id, org_id=row.org_id, role=row.role))
    audit.record(db, "member.joined", org_id=row.org_id, user=user, ip=client_ip(request), role=row.role)
    db.commit()


@router.get("/{org_id}/audit")
def audit_log(ctx: Admin, page: int = Query(1, ge=1, le=10_000), page_size: int = Query(50, ge=1, le=200),
              action: str | None = Query(None, max_length=80), actor: str | None = Query(None, max_length=254),
              ) -> Page[AuditOut]:
    query = select(AuditLog).where(AuditLog.org_id == ctx.org_id)
    if action:
        query = query.where(AuditLog.action.startswith(action, autoescape=True))
    if actor:
        query = query.where(AuditLog.actor_email.ilike(like(actor)))
    return paginate(ctx.db, query, page, page_size, (AuditLog.id.desc(),), AuditOut.model_validate)
