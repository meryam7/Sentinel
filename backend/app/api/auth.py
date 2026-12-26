import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, BackgroundTasks, Cookie, Header, HTTPException, Request, Response
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import DB, CurrentUser
from app.api.schemas import (
    ForgotPasswordIn,
    LoginIn,
    MeOut,
    PasswordIn,
    ProfileIn,
    RegisterIn,
    ResetPasswordIn,
    TokenOut,
    UserOut,
)
from app.core.config import get_settings
from app.core.ratelimit import client_ip, hit
from app.core.security import create_access_token, hash_password, hash_token, new_opaque_token, verify_password
from app.models import Invitation, Membership, Organization, RefreshToken, User, Workspace
from app.services import audit, mail, password_reset
from app.services.notifications import DEFAULT_USER_SETTINGS
from app.services.orgs import create_organization

router = APIRouter(prefix="/auth", tags=["Authentication"])
COOKIE = "sentinel_refresh"
COOKIE_PATH = "/api/auth"


def _issue(db: Session, response: Response, user: User, family: uuid.UUID | None = None) -> TokenOut:
    s = get_settings()
    refresh, digest = new_opaque_token()
    lifetime = timedelta(days=s.refresh_token_days)
    db.add(RefreshToken(user_id=user.id, family_id=family or uuid.uuid4(), token_hash=digest,
                        expires_at=datetime.now(UTC) + lifetime))
    response.set_cookie(COOKIE, refresh, max_age=int(lifetime.total_seconds()), httponly=True, samesite="strict",
                        secure=s.cookie_secure, path=COOKIE_PATH)
    access, expires = create_access_token(user.id, user.token_version)
    return TokenOut(access_token=access, expires_at=expires)


def _revoke_all(db: Session, user: User) -> None:
    user.token_version += 1
    db.execute(update(RefreshToken).where(RefreshToken.user_id == user.id, RefreshToken.revoked_at.is_(None))
               .values(revoked_at=datetime.now(UTC)))
    password_reset.cancel(db, user.id)


@router.post("/register", status_code=201)
def register(body: RegisterIn, request: Request, response: Response, db: DB) -> TokenOut:
    """Creates an account with a new organization, or joins the organization of an invitation."""
    ip = client_ip(request)
    hit("register", ip, get_settings().login_rate_per_minute, 60)
    email = body.email.lower()
    invitation = None
    if body.invitation_token:
        invitation = db.scalar(select(Invitation).where(
            Invitation.token_hash == hash_token(body.invitation_token), Invitation.accepted_at.is_(None),
            Invitation.expires_at > datetime.now(UTC)).with_for_update())
        if invitation is None or invitation.email != email:
            raise HTTPException(400, "This invitation is not valid for this e-mail address, or it has expired.")
    elif not get_settings().allow_registration:
        raise HTTPException(403, "Registration is by invitation only.")
    elif not body.organization_name:
        raise HTTPException(422, "Enter an organization name.")
    user = User(email=email, full_name=body.full_name, password_hash=hash_password(body.password),
                settings=dict(DEFAULT_USER_SETTINGS))
    db.add(user)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(409, "An account with this e-mail address already exists. Sign in instead.") from exc
    if invitation:
        org_id = invitation.org_id
        invitation.accepted_at = datetime.now(UTC)
        db.add(Membership(user_id=user.id, org_id=org_id, role=invitation.role))
        audit.record(db, "member.joined", org_id=org_id, user=user, ip=ip, role=invitation.role)
    else:
        org_id = create_organization(db, body.organization_name, user).id
        audit.record(db, "organization.created", org_id=org_id, user=user, target_type="organization",
                     target_id=org_id, ip=ip)
    token = _issue(db, response, user)
    db.commit()
    return token


@router.post("/login")
def login(body: LoginIn, request: Request, response: Response, db: DB) -> TokenOut:
    ip, email = client_ip(request), body.email.lower()
    limit = get_settings().login_rate_per_minute
    hit("login-ip", ip, limit, 60)
    # Second limit per account, against guessing spread over many addresses.
    hit("login-account", hash_token(email)[:32], limit * 3, 900)
    user = db.scalar(select(User).where(User.email == email))
    valid = verify_password(body.password, user.password_hash if user else None)
    orgs = db.scalars(select(Membership.org_id).where(Membership.user_id == user.id)).all() if user else []
    action = "auth.login" if valid and user.is_active else "auth.login_failed"
    for org_id in orgs or [None]:
        audit.record(db, action, org_id=org_id, user=user, email=email, ip=ip)
    if action == "auth.login_failed":
        db.commit()
        raise HTTPException(401, "The e-mail address or password is incorrect.")
    token = _issue(db, response, user)
    db.commit()
    return token


@router.post("/password/forgot", status_code=202)
def forgot_password(body: ForgotPasswordIn, request: Request, background: BackgroundTasks) -> None:
    """Sends a verification code. The answer is the same whether or not the account exists."""
    if not mail.available():
        raise HTTPException(503, "Password reset by e-mail is not set up on this server. Ask its administrator.")
    ip, email = client_ip(request), body.email.lower()
    hit("forgot-ip", ip, 10, 3600)
    hit("forgot-account", hash_token(email)[:32], 3, 900)
    background.add_task(password_reset.request, email, ip)


@router.post("/password/reset", status_code=204)
def reset_password(body: ResetPasswordIn, request: Request, db: DB) -> None:
    """Sets a new password with the code from the e-mail and ends all sessions."""
    ip = client_ip(request)
    hit("reset-ip", ip, 10, 60)
    user = password_reset.verify(db, body.email.lower(), body.code)
    if user is None:
        db.commit()
        raise HTTPException(400, "This code is incorrect or has expired. Check it, or ask for a new one.")
    user.password_hash = hash_password(body.new_password)
    _revoke_all(db, user)
    password_reset.record(db, "auth.password_reset", user, ip)
    db.commit()


@router.post("/refresh")
def refresh(request: Request, response: Response, db: DB, sentinel_refresh: str | None = Cookie(None),
            x_requested_with: str | None = Header(None)) -> TokenOut:
    """Exchanges the refresh cookie for a new access token and rotates the cookie."""
    hit("refresh", client_ip(request), 60, 60)
    # A cross-site form cannot set this header, which backs up the SameSite cookie attribute.
    if not sentinel_refresh or not x_requested_with:
        raise HTTPException(401, "Sign in to continue.")
    stored = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_token(sentinel_refresh))
                       .with_for_update())
    now = datetime.now(UTC)
    if stored is None or stored.expires_at <= now:
        raise HTTPException(401, "Your session has expired. Sign in again.")
    user = db.get(User, stored.user_id)
    if stored.revoked_at:
        # Two tabs refreshing together are harmless; later reuse means the token was probably copied.
        if now - stored.revoked_at > timedelta(seconds=10):
            db.execute(update(RefreshToken).where(RefreshToken.family_id == stored.family_id,
                                                  RefreshToken.revoked_at.is_(None)).values(revoked_at=now))
            audit.record(db, "auth.refresh_reuse_detected", user=user, ip=client_ip(request))
            db.commit()
        raise HTTPException(401, "Your session has expired. Sign in again.")
    if not user.is_active:
        raise HTTPException(401, "Your session has expired. Sign in again.")
    stored.revoked_at = now
    token = _issue(db, response, user, stored.family_id)
    db.commit()
    return token


@router.post("/logout", status_code=204)
def logout(response: Response, db: DB, sentinel_refresh: str | None = Cookie(None)) -> None:
    if sentinel_refresh:
        family = select(RefreshToken.family_id).where(RefreshToken.token_hash == hash_token(sentinel_refresh))
        db.execute(update(RefreshToken).where(RefreshToken.family_id.in_(family), RefreshToken.revoked_at.is_(None))
                   .values(revoked_at=datetime.now(UTC)))
        db.commit()
    response.delete_cookie(COOKIE, path=COOKIE_PATH)


@router.post("/logout-all", status_code=204)
def logout_all(user: CurrentUser, response: Response, db: DB) -> None:
    """Ends every session of the current user, including outstanding access tokens."""
    _revoke_all(db, user)
    db.commit()
    response.delete_cookie(COOKIE, path=COOKIE_PATH)


@router.get("/me")
def me(user: CurrentUser, db: DB) -> MeOut:
    rows = db.execute(select(Membership, Organization).join(Organization, Organization.id == Membership.org_id)
                      .where(Membership.user_id == user.id).order_by(Membership.created_at)).all()
    spaces: dict[uuid.UUID, list] = {}
    for w in db.scalars(select(Workspace).where(Workspace.org_id.in_([o.id for _, o in rows]))
                        .order_by(Workspace.created_at)):
        spaces.setdefault(w.org_id, []).append(w)
    return MeOut.model_validate({
        "user": UserOut.model_validate(user),
        "memberships": [{"org_id": o.id, "org_name": o.name, "role": m.role, "workspaces": spaces.get(o.id, [])}
                        for m, o in rows]}, from_attributes=True)


@router.patch("/me")
def update_me(body: ProfileIn, user: CurrentUser, db: DB) -> UserOut:
    if body.full_name:
        user.full_name = body.full_name
    if body.settings:
        user.settings = body.settings.model_dump()
    db.commit()
    return UserOut.model_validate(user)


@router.post("/me/password")
def change_password(body: PasswordIn, user: CurrentUser, request: Request, response: Response, db: DB) -> TokenOut:
    """Changes the password, ends all other sessions and returns a token for this one."""
    hit("password", str(user.id), 5, 300)
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(400, "The current password is incorrect.")
    user.password_hash = hash_password(body.new_password)
    _revoke_all(db, user)
    for org_id in db.scalars(select(Membership.org_id).where(Membership.user_id == user.id)).all():
        audit.record(db, "auth.password_changed", org_id=org_id, user=user, ip=client_ip(request))
    token = _issue(db, response, user)
    db.commit()
    return token
