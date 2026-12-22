"""FastAPI authentication dependencies with active-user and token-revocation checks."""

from typing import Annotated
import hmac

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.revoked_token import RevokedToken
from app.models.user import User
from app.security.session_state import touch_session
from app.security.jwt import TokenValidationError, decode_access_token, session_binding

_bearer_scheme = HTTPBearer(auto_error=False)


def get_token_payload(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)],
) -> dict:
    """Validate Bearer JWT syntax, signature, and expiry, returning decoded claims."""
    auth_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise auth_error

    try:
        return decode_access_token(credentials.credentials)
    except TokenValidationError:
        raise auth_error from None


def get_current_user(
    payload: Annotated[dict, Depends(get_token_payload)],
    db: Annotated[Session, Depends(get_db)],
) -> User:
    """Authenticate the caller via Bearer JWT, verify non-revoked jti, and return active User."""
    auth_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    jti = payload["jti"]
    is_revoked = db.scalar(select(RevokedToken.id).where(RevokedToken.jti == jti))
    if is_revoked is not None:
        raise auth_error

    user_id = int(payload["sub"])
    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise auth_error

    if not hmac.compare_digest(payload.get("binding", ""), session_binding(user.password_hash)):
        raise auth_error
    if not touch_session(db, user_id, jti):
        raise auth_error
    return user
