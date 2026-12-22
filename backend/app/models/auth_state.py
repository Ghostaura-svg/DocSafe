"""Server-side per-token activity and per-account failed sign-in counters."""

from sqlalchemy import ForeignKey, String, Float
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base


class LoginAttempt(Base):
    __tablename__ = "login_attempts"
    account: Mapped[str] = mapped_column(String(64), primary_key=True)
    failures: Mapped[int]
    locked_until: Mapped[float] = mapped_column(Float)


class ActiveSession(Base):
    __tablename__ = "active_sessions"
    jti: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    last_active: Mapped[float] = mapped_column(Float, index=True)
