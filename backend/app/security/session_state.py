"""Database-backed session activity and account lockouts across API workers."""
import hashlib
import math
from time import time

from fastapi import HTTPException
from sqlalchemy import delete, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from app.models.auth_state import ActiveSession, LoginAttempt
from app.security.jwt import create_access_token, decode_access_token

IDLE_SECONDS = 15 * 60


def open_session(db, user, password_hash):
    token, ttl = create_access_token(user_id=user.id, email=user.email, password_hash=password_hash)
    now = time()
    db.execute(delete(ActiveSession).where(ActiveSession.last_active <= now - IDLE_SECONDS))
    db.add(ActiveSession(jti=decode_access_token(token)["jti"], user_id=user.id, last_active=now))
    return token, ttl


def touch_session(db, user_id, jti):
    now = time()
    # Check and touch in one statement. An expired row cannot be revived.
    result = db.execute(update(ActiveSession).where(
        ActiveSession.jti == jti, ActiveSession.user_id == user_id,
        ActiveSession.last_active > now - IDLE_SECONDS,
    ).values(last_active=now))
    db.commit()
    return result.rowcount == 1


def locked_error(seconds):
    return HTTPException(
        status_code=429, detail=f"Too many failed attempts. Try again in {seconds} seconds.",
        headers={"Retry-After": str(seconds)},
    )


def account_key(email):
    return hashlib.sha256(email.encode()).hexdigest()


def login_counter(db, email):
    # Serialize concurrent attempts for one normalized address, including unknown accounts.
    key = account_key(email)
    insert = sqlite_insert if db.get_bind().dialect.name == "sqlite" else pg_insert
    db.execute(insert(LoginAttempt).values(
        account=key, failures=0, locked_until=0,
    ).on_conflict_do_nothing(index_elements=["account"]))
    counter = db.scalar(select(LoginAttempt).where(
        LoginAttempt.account == key
    ).with_for_update().execution_options(populate_existing=True))
    remaining = math.ceil(counter.locked_until - time())
    if remaining > 0:
        db.rollback()
        raise locked_error(remaining)
    if counter.locked_until:
        counter.failures = 0
        counter.locked_until = 0
    return counter
