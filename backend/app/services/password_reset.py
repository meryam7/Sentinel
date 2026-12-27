"""Password reset with a six-digit code sent by e-mail."""
import hashlib
import hmac
import logging
import secrets
import urllib.error
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db import session_scope
from app.models import Membership, PasswordReset, User
from app.services import audit, mail

log = logging.getLogger(__name__)
MINUTES = 10
MAX_ATTEMPTS = 5
# Six digits can be guessed, so the number of codes per day limits the total number of guesses.
MAX_PER_DAY = 10


def _digest(user_id: uuid.UUID, code: str) -> str:
    # Keyed, because all codes could be tried against a plain hash in a stolen database.
    return hmac.new(get_settings().secret_key.encode(), f"reset:{user_id}:{code}".encode(), hashlib.sha256).hexdigest()


def record(db: Session, action: str, user: User, ip: str) -> None:
    for org_id in db.scalars(select(Membership.org_id).where(Membership.user_id == user.id)).all() or [None]:
        audit.record(db, action, org_id=org_id, user=user, ip=ip)


def cancel(db: Session, user_id: uuid.UUID) -> None:
    db.execute(update(PasswordReset).where(PasswordReset.user_id == user_id, PasswordReset.used_at.is_(None))
               .values(used_at=datetime.now(UTC)))


def request(email: str, ip: str) -> None:
    """Runs after the response, so neither its time nor its content reveals whether the account exists."""
    try:
        with session_scope() as db:
            user = db.scalar(select(User).where(User.email == email).with_for_update())
            if user is None or not user.is_active:
                return
            now = datetime.now(UTC)
            recent = db.scalar(select(func.count()).select_from(PasswordReset).where(
                PasswordReset.user_id == user.id, PasswordReset.created_at > now - timedelta(days=1)))
            if recent >= MAX_PER_DAY:
                log.warning("Daily limit of password reset codes reached for user %s", user.id)
                return
            cancel(db, user.id)
            code = f"{secrets.randbelow(10**6):06d}"
            db.add(PasswordReset(user_id=user.id, code_hash=_digest(user.id, code),
                                 expires_at=now + timedelta(minutes=MINUTES)))
            record(db, "auth.password_reset_requested", user, ip)
        ignore = "If you did not ask for this, ignore this message. Your password has not changed."
        mail.send(
            email, "Your Sentinel verification code",
            f"Your verification code is {code}\n\nIt is valid for {MINUTES} minutes. Do not share it with anyone.\n\n"
            f"{ignore}\n",
            '<div style="font-family:Arial,sans-serif;font-size:15px;line-height:1.5;color:#111;max-width:440px">'
            "<p><strong>Sentinel</strong></p><p>Use this code to choose a new password:</p>"
            f'<p style="font-size:30px;font-weight:bold;letter-spacing:6px;color:#6d28d9;margin:20px 0">{code}</p>'
            f"<p>It is valid for {MINUTES} minutes. Do not share it with anyone.</p>"
            f'<p style="color:#666">{ignore}</p></div>')
    except urllib.error.HTTPError as exc:
        reason = exc.read(300).decode(errors="replace")
        log.error("The e-mail service refused a password reset e-mail: %s %s", exc.code, reason)
    except Exception:
        log.exception("Could not send a password reset e-mail")


def verify(db: Session, email: str, code: str) -> User | None:
    """Checks a code and uses it up. The caller commits in both cases, so wrong attempts are counted."""
    row = db.execute(
        select(PasswordReset, User).join(User, User.id == PasswordReset.user_id)
        .where(User.email == email, User.is_active, PasswordReset.used_at.is_(None),
               PasswordReset.expires_at > datetime.now(UTC), PasswordReset.attempts < MAX_ATTEMPTS)
        .order_by(PasswordReset.created_at.desc()).limit(1).with_for_update()).first()
    if row is None:
        return None
    reset, user = row
    if not hmac.compare_digest(reset.code_hash, _digest(user.id, code)):
        reset.attempts += 1
        return None
    cancel(db, user.id)
    return user
