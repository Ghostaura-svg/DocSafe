"""JWT access token creation and validation utilities."""

from datetime import datetime, timedelta, timezone
from typing import Any
import uuid
import hmac

import jwt
from jwt import InvalidTokenError

from app.core.config import settings


class TokenValidationError(Exception):
    """Raised when an access token is missing, malformed, expired, or invalid."""


def session_binding(password_hash: str) -> str:
    """Invalidate previously issued sessions when a user's password hash changes."""
    return hmac.digest(
        settings.get_jwt_secret().encode(), b"session-v1:" + password_hash.encode(), "sha256"
    ).hex()


def create_access_token(
    *,
    user_id: int,
    email: str,
    password_hash: str = "",
    expires_delta: timedelta | None = None,
) -> tuple[str, int]:
    """Create a signed JWT access token and return (token, expires_in_seconds)."""
    now = datetime.now(timezone.utc)
    delta = expires_delta or timedelta(minutes=settings.access_token_expire_minutes)
    expires_at = now + delta
    payload: dict[str, Any] = {
        "sub": str(user_id),
        "email": email,
        "binding": session_binding(password_hash),
        "type": "access",
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
        "jti": uuid.uuid4().hex,
    }
    token = jwt.encode(payload, settings.get_jwt_secret(), algorithm=settings.jwt_algorithm)
    return token, int(delta.total_seconds())


def decode_access_token(token: str) -> dict[str, Any]:
    """Validate and decode a JWT access token."""
    try:
        payload = jwt.decode(
            token,
            settings.get_jwt_secret(),
            algorithms=[settings.jwt_algorithm],
            options={"require": ["sub", "exp", "iat", "type", "jti"]},
        )
    except InvalidTokenError as exc:
        raise TokenValidationError("Invalid or expired authentication token.") from exc

    if payload.get("type") != "access":
        raise TokenValidationError("Invalid token type.")

    sub = payload.get("sub")
    jti = payload.get("jti")
    if not isinstance(sub, str) or not sub.isdigit() or not isinstance(jti, str) or not jti:
        raise TokenValidationError("Invalid token claims.")

    return payload
