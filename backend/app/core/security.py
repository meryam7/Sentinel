import hashlib
import secrets
import uuid
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from app.core.config import get_settings

ALGORITHM = "HS256"
ISSUER = "sentinel"
_hasher = PasswordHasher()
# Verified when an account does not exist, so response time does not reveal which e-mails are registered.
_DUMMY_HASH = _hasher.hash(secrets.token_hex(16))


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, hashed: str | None) -> bool:
    try:
        _hasher.verify(hashed or _DUMMY_HASH, password)
    except (VerificationError, InvalidHashError):
        return False
    return hashed is not None


def create_access_token(user_id: uuid.UUID, token_version: int) -> tuple[str, datetime]:
    s = get_settings()
    now = datetime.now(UTC)
    expires = now + timedelta(minutes=s.access_token_minutes)
    payload = {
        "sub": str(user_id),
        "ver": token_version,
        "typ": "access",
        "iss": ISSUER,
        "iat": now,
        "exp": expires,
    }
    return jwt.encode(payload, s.secret_key, algorithm=ALGORITHM), expires


def decode_access_token(token: str) -> dict:
    """Raises jwt.PyJWTError on any problem."""
    claims = jwt.decode(
        token,
        get_settings().secret_key,
        algorithms=[ALGORITHM],
        issuer=ISSUER,
        options={"require": ["exp", "sub", "ver", "typ"]},
    )
    if claims["typ"] != "access":
        raise jwt.InvalidTokenError("wrong token type")
    return claims


def new_opaque_token() -> tuple[str, str]:
    """Returns (token, sha256). Only the hash is stored."""
    token = secrets.token_urlsafe(48)
    return token, hash_token(token)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
