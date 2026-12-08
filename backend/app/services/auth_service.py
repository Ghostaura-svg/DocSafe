"""Authentication, rate-limited login, and token revocation service."""

from datetime import datetime, timezone

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.revoked_token import RevokedToken
from app.models.user import User
from app.security.jwt import create_access_token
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
    account_ip_key = f"login:acct:{ip_label}:{normalized}"

    # Check both per-IP overall traffic and per-(IP, account) failed-attempt window.
    auth_rate_limiter.check_limit(
        ip_key,
        limit=settings.login_ip_rate_limit,
        window_seconds=settings.auth_rate_limit_window_seconds,
    )
    auth_rate_limiter.check_limit(
        account_ip_key,
        limit=settings.login_account_rate_limit,
        window_seconds=settings.auth_rate_limit_window_seconds,
    )

    auth_rate_limiter.record_hit(
        ip_key,
        limit=settings.login_ip_rate_limit,
        window_seconds=settings.auth_rate_limit_window_seconds,
    )

    user = db.scalar(select(User).where(User.email == normalized))

    if user is None or not verify_password(user.password_hash, password):
        record_audit_event(
            db,
            event_type="LOGIN_FAILED",
            outcome="FAILURE",
            user_id=user.id if user is not None else None,
            actor_email=normalized,
            details="Invalid email or password",
            ip_address=ip_address,
            commit=True,
        )
        auth_rate_limiter.record_hit(
            account_ip_key,
            limit=settings.login_account_rate_limit,
            window_seconds=settings.auth_rate_limit_window_seconds,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    if not user.is_active:
        record_audit_event(
            db,
            event_type="LOGIN_FAILED",
            outcome="DENIED",
            user_id=user.id,
            actor_email=user.email,
            details="Inactive account attempted login",
            ip_address=ip_address,
            commit=True,
        )
        auth_rate_limiter.record_hit(
            account_ip_key,
            limit=settings.login_account_rate_limit,
            window_seconds=settings.auth_rate_limit_window_seconds,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    # Clear per-(IP, account) failed-attempt history on successful authentication.
    auth_rate_limiter.reset_key(account_ip_key)

    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)

    token, expires_in = create_access_token(user_id=user.id, email=user.email)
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
