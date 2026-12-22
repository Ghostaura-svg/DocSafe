"""Authentication, rate-limited login, and token revocation service."""

from datetime import datetime, timezone

from fastapi import HTTPException, status
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.revoked_token import RevokedToken
from app.models.user import User
from app.models.auth_state import ActiveSession
from app.security import session_state
from app.security.passwords import hash_password, needs_rehash, verify_password
from app.security.rate_limit import auth_rate_limiter
from app.services.audit_service import record_audit_event


def normalize_email(email: str) -> str:
    """Normalize email addresses consistently for uniqueness and lookups."""
    return email.strip().lower()


def register_user(
    db: Session,
    *,
    full_name: str,
    email: str,
    password: str,
    ip_address: str | None = None,
) -> User:
    """Register a new user with an Argon2id password hash and IP rate limiting."""
    ip_key = f"register:ip:{ip_address or 'unknown'}"
    auth_rate_limiter.record_hit(
        ip_key,
        limit=settings.register_ip_rate_limit,
        window_seconds=settings.auth_rate_limit_window_seconds,
    )

    normalized = normalize_email(email)
    existing = db.scalar(select(User).where(User.email == normalized))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    user = User(
        full_name=full_name.strip(),
        email=normalized,
        password_hash=hash_password(password),
        is_active=True,
    )
    db.add(user)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        ) from None

    record_audit_event(
        db,
        event_type="USER_REGISTERED",
        outcome="SUCCESS",
        user_id=user.id,
        actor_email=user.email,
        details="User account registered",
        ip_address=ip_address,
        commit=False,
    )
    db.commit()
    db.refresh(user)
    return user


def authenticate_user(
    db: Session,
    *,
    email: str,
    password: str,
    ip_address: str | None = None,
) -> tuple[User, str, int]:
    """Verify credentials with rate limiting, record audit outcome, and return JWT."""
    normalized = normalize_email(email)
    ip_label = ip_address or "unknown"
    ip_key = f"login:ip:{ip_label}"
    auth_rate_limiter.record_hit(
        ip_key,
        limit=settings.login_ip_rate_limit,
        window_seconds=settings.auth_rate_limit_window_seconds,
    )

    counter = session_state.login_counter(db, normalized)
    user = db.scalar(select(User).where(User.email == normalized))
    if user is None or not verify_password(user.password_hash, password) or not user.is_active:
        counter.failures += 1
        locked = counter.failures >= settings.login_account_rate_limit
        if locked:
            counter.locked_until = session_state.time() + settings.login_lockout_seconds
        record_audit_event(
            db, event_type="LOGIN_FAILED", outcome="FAILURE",
            user_id=user.id if user else None, actor_email=normalized,
            details="Invalid email or password", ip_address=ip_address, commit=True,
        )
        if locked:
            raise session_state.locked_error(settings.login_lockout_seconds)
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    db.delete(counter)
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)

    token, expires_in = session_state.open_session(db, user, user.password_hash)
    record_audit_event(
        db,
        event_type="LOGIN_SUCCESS",
        outcome="SUCCESS",
        user_id=user.id,
        actor_email=user.email,
        details="User authenticated via JWT",
        ip_address=ip_address,
        commit=False,
    )
    db.commit()
    db.refresh(user)
    return user, token, expires_in


def logout_user(
    db: Session,
    *,
    token_payload: dict,
    user: User,
    ip_address: str | None = None,
) -> None:
    """Revoke the current JWT identifier (jti) and record logout audit event."""
    jti = token_payload["jti"]
    exp_ts = int(token_payload["exp"])
    expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc)

    db.execute(delete(ActiveSession).where(ActiveSession.jti == jti))
    existing = db.scalar(select(RevokedToken).where(RevokedToken.jti == jti))
    if existing is None:
        db.add(
            RevokedToken(
                jti=jti,
                user_id=user.id,
                expires_at=expires_at,
            )
        )
    record_audit_event(
        db,
        event_type="LOGOUT_SUCCESS",
        outcome="SUCCESS",
        user_id=user.id,
        actor_email=user.email,
        details="Session token revoked on logout",
        ip_address=ip_address,
        commit=False,
    )
    db.commit()


def change_password(
    db: Session, *, user: User, current_password: str, new_password: str, ip_address: str | None
) -> tuple[str, int]:
    key = f"password-change:{user.id}"
    auth_rate_limiter.record_hit(
        key, limit=settings.login_account_rate_limit,
        window_seconds=settings.auth_rate_limit_window_seconds,
    )
    if not verify_password(user.password_hash, current_password):
        raise HTTPException(status_code=400, detail="Current password is incorrect.")
    if current_password == new_password:
        raise HTTPException(status_code=400, detail="Choose a different new password.")
    new_hash = hash_password(new_password)
    result = db.execute(
        update(User).where(User.id == user.id, User.password_hash == user.password_hash)
        .values(password_hash=new_hash)
    )
    if result.rowcount != 1:
        db.rollback()
        raise HTTPException(status_code=409, detail="Password changed. Sign in again.")
    record_audit_event(
        db, event_type="PASSWORD_CHANGED", outcome="SUCCESS", user_id=user.id,
        actor_email=user.email, details="Password changed", ip_address=ip_address, commit=False,
    )
    db.execute(delete(ActiveSession).where(ActiveSession.user_id == user.id))
    token = session_state.open_session(db, user, new_hash)
    db.commit()
    auth_rate_limiter.reset_key(key)
    return token
