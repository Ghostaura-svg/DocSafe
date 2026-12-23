"""Password recovery with single-use, database-backed challenges."""
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from urllib.request import Request as MailRequest, urlopen

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, EmailStr, Field, field_validator
from sqlalchemy import Column, Integer, String, delete, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.database.base import Base
from app.database.session import get_db
from app.models.auth_state import ActiveSession
from app.models.user import User
from app.schemas.auth import UserRegisterRequest
from app.security.passwords import hash_password, verify_password
from app.services.auth_service import normalize_email
from app.services.audit_service import get_client_ip, record_audit_event

router = APIRouter(prefix="/recovery")
INVALID = "Invalid or expired code. Request a new code if needed."


class Challenge(Base):
    __tablename__ = "password_recovery"
    key = Column(String(64), primary_key=True)
    digest = Column(String(64), nullable=False)
    expires = Column(Integer, nullable=False)
    attempts = Column(Integer, nullable=False)
    sent = Column(Integer, nullable=False)
    count = Column(Integer, nullable=False)
    window = Column(Integer, nullable=False)


class Address(BaseModel):
    email: EmailStr


class Verification(Address):
    code: str = Field(pattern=r"^[0-9]{6}$")


class Reset(Address):
    ticket: str = Field(min_length=40, max_length=64)
    password: str = Field(min_length=8, max_length=16)
    confirm_password: str = Field(min_length=8, max_length=16)

    @field_validator("password")
    @classmethod
    def strong(cls, value):
        return UserRegisterRequest.validate_password_strength(value)


def mac(*parts):
    return hmac.new(settings.get_jwt_secret().encode(),
                    json.dumps(["recovery", *parts]).encode(), hashlib.sha256).hexdigest()


def deliver(email, code):
    sender = os.environ["RESET_FROM_EMAIL"]
    body = (f"Your DocuSafe password reset code is {code}. It expires in 10 minutes. "
            "Do not share this code. If you did not request it, ignore this message.")
    subject = "Your DocuSafe password reset code"
    if os.getenv("BREVO_API_KEY"):
        url = "https://api.brevo.com/v3/smtp/email"
        headers = {"api-key": os.environ["BREVO_API_KEY"]}
        data = {"sender": {"email": sender, "name": "DocuSafe"},
                "to": [{"email": email}], "subject": subject, "textContent": body}
    else:
        url = "https://api.resend.com/emails"
        headers = {"Authorization": "Bearer " + os.environ["RESEND_API_KEY"]}
        data = {"from": f"DocuSafe <{sender}>", "to": [email], "subject": subject, "text": body}
    headers["Content-Type"] = "application/json"
    try:
        with urlopen(MailRequest(url, json.dumps(data).encode(), headers), timeout=8):
            pass
    except OSError as exc:
        logging.getLogger(__name__).error("Recovery email delivery failed (status %s)", getattr(exc, "code", "network"))
        raise HTTPException(503, "We couldn’t send your code. Please try again shortly.") from exc


def bucket(db, key, now):
    # Initialise counters atomically across concurrent serverless workers.
    from sqlalchemy.dialects.postgresql import insert
    if db.get_bind().dialect.name == "sqlite":
        from sqlalchemy.dialects.sqlite import insert
    db.execute(insert(Challenge).values(key=key, digest="", expires=0, attempts=0,
               sent=0, count=0, window=now).on_conflict_do_nothing(index_elements=["key"]))
    row = db.get(Challenge, key, with_for_update=True)
    if now >= row.window + 3600:
        row.window, row.count = now, 0
    return row


@router.post("/request")
def request_code(data: Address, request: Request, db: Session = Depends(get_db)):
    if not os.getenv("RESET_FROM_EMAIL") or not (os.getenv("BREVO_API_KEY") or os.getenv("RESEND_API_KEY")):
        raise HTTPException(503, "Password recovery email is not configured yet.")
    now = int(time.time())
    email = normalize_email(data.email)
    db.execute(delete(Challenge).where(Challenge.window < now - 7200))
    ip = bucket(db, mac("ip", get_client_ip(request)), now)
    if ip.count >= 20:
        raise HTTPException(429, "Too many requests. Try again later.")
    ip.count += 1
    db.commit()  # Count unsuccessful lookups as well as successful requests.
    user = db.scalar(select(User).filter_by(email=email, is_active=True))
    if user is None:
        raise HTTPException(404, "This email isn’t registered. Enter the email you used to sign up.")
    row = bucket(db, mac("email", email), now)
    if row.count >= 5:
        raise HTTPException(429, "Too many requests. Please try again later.")
    if now < row.sent + 60:
        wait = row.sent + 60 - now
        raise HTTPException(429, f"Please wait {wait} seconds before requesting another code.")
    code = f"{secrets.randbelow(1000000):06d}"
    row.sent, row.expires, row.attempts = now, now + 600, 0
    row.count += 1
    row.digest = mac("otp", email, user.password_hash, code)
    # Commit only after provider acceptance. A failed resend keeps the previous code valid.
    deliver(user.email, code)
    db.commit()
    return {"accepted": True}


def challenge(db, email):
    row = db.get(Challenge, mac("email", email), with_for_update=True)
    user = db.scalar(select(User).filter_by(email=email, is_active=True).with_for_update())
    if not user or not row or row.expires <= time.time() or row.attempts >= 5:
        raise HTTPException(400, INVALID)
    return user, row


@router.post("/verify")
def verify(data: Verification, db: Session = Depends(get_db)):
    email = normalize_email(data.email)
    user, row = challenge(db, email)
    if not hmac.compare_digest(row.digest, mac("otp", email, user.password_hash, data.code)):
        row.attempts += 1
        db.commit()
        raise HTTPException(400, INVALID)
    ticket = secrets.token_urlsafe(32)
    row.digest = mac("ticket", email, user.password_hash, ticket)
    row.expires = int(time.time()) + 300
    db.commit()
    return {"ticket": ticket}


@router.post("/reset")
def reset(data: Reset, request: Request, db: Session = Depends(get_db)):
    email = normalize_email(data.email)
    user, row = challenge(db, email)
    if not hmac.compare_digest(row.digest, mac("ticket", email, user.password_hash, data.ticket)):
        raise HTTPException(400, "Reset expired. Request another code.")
    if data.password != data.confirm_password:
        raise HTTPException(400, "Passwords do not match.")
    if verify_password(user.password_hash, data.password):
        raise HTTPException(400, "Choose a different password.")
    user.password_hash = hash_password(data.password)
    row.digest, row.expires = "", 0
    db.execute(delete(ActiveSession).where(ActiveSession.user_id == user.id))
    record_audit_event(db, event_type="PASSWORD_CHANGED", outcome="SUCCESS", user_id=user.id,
                       actor_email=user.email, details="Password reset by email",
                       ip_address=get_client_ip(request), commit=False)
    db.commit()
    return {"changed": True}
