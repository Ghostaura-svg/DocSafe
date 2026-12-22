"""Append-only security audit log database model with ORM immutability guard."""

from datetime import datetime

from sqlalchemy import DateTime, Integer, String, event, func
from sqlalchemy.orm import Mapped, Session, mapped_column

from app.database.base import Base



class AuditLogImmutabilityError(RuntimeError):
    """Raised if application code attempts to modify or delete an audit log record."""


class AuditLog(Base):
    """Append-only record of security-relevant events in DocuSafe."""

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    # Historical identifier included in the immutable audit hash, even after deletion.
    user_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    actor_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    document_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)
    details: Mapped[str | None] = mapped_column(String(500), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    previous_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    entry_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), index=True
    )



@event.listens_for(Session, "before_flush")
def _prevent_audit_log_mutation(session: Session, flush_context, instances) -> None:
    """Block ORM updates or deletions of existing AuditLog rows."""
    for obj in session.dirty:
        if isinstance(obj, AuditLog) and session.is_modified(obj, include_collections=False):
            raise AuditLogImmutabilityError(
                "Audit log records are append-only and cannot be modified."
            )
    for obj in session.deleted:
        if isinstance(obj, AuditLog):
            raise AuditLogImmutabilityError(
                "Audit log records are append-only and cannot be deleted."
            )
