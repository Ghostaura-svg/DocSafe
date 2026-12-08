"""Centralized append-only security audit logging service with SHA-256 hash chaining."""

from datetime import datetime, timezone
import hashlib

from fastapi import Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.audit_log import AuditLog

GENESIS_HASH = "0" * 64


def _normalize_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def compute_audit_entry_hash(
    *,
    previous_hash: str,
    created_at: datetime,
    user_id: int | None,
    actor_email: str | None,
    document_id: int | None,
    event_type: str,
    outcome: str,
    details: str | None,
    ip_address: str | None,
) -> str:
    """Compute a deterministic SHA-256 chain hash for an audit log record."""
    ts_str = _normalize_utc(created_at).isoformat(timespec="microseconds")
    canonical = "|".join(
        [
            previous_hash,
            ts_str,
            "" if user_id is None else str(user_id),
            actor_email or "",
            "" if document_id is None else str(document_id),
            event_type,
            outcome,
            details or "",
            ip_address or "",
        ]
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def get_client_ip(request: Request | None) -> str | None:
    """Extract a sanitized client IP string from an incoming FastAPI request."""
    if request is None or request.client is None:
        return None
    return request.client.host[:64]


def record_audit_event(
    db: Session,
    *,
    event_type: str,
    outcome: str,
    user_id: int | None = None,
    actor_email: str | None = None,
    document_id: int | None = None,
    details: str | None = None,
    ip_address: str | None = None,
    commit: bool = True,
) -> AuditLog:
    """Append an immutable, hash-chained audit log record without storing secrets."""
    safe_details = details[:500] if details else None
    safe_email = actor_email[:255] if actor_email else None
    safe_event_type = event_type[:64]
    safe_outcome = outcome[:16]
    safe_ip = ip_address[:64] if ip_address else None
    created_at = datetime.now(timezone.utc)

    latest_hash = db.scalar(
        select(AuditLog.entry_hash)
        .where(AuditLog.entry_hash.is_not(None))
        .order_by(AuditLog.id.desc())
        .limit(1)
    )
    previous_hash = latest_hash or GENESIS_HASH
    entry_hash = compute_audit_entry_hash(
        previous_hash=previous_hash,
        created_at=created_at,
        user_id=user_id,
        actor_email=safe_email,
        document_id=document_id,
        event_type=safe_event_type,
        outcome=safe_outcome,
        details=safe_details,
        ip_address=safe_ip,
    )

    entry = AuditLog(
        user_id=user_id,
        actor_email=safe_email,
        document_id=document_id,
        event_type=safe_event_type,
        outcome=safe_outcome,
        details=safe_details,
        ip_address=safe_ip,
        previous_hash=previous_hash,
        entry_hash=entry_hash,
        created_at=created_at,
    )
    db.add(entry)
    if commit:
        db.commit()
        db.refresh(entry)
    return entry


def verify_audit_chain(db: Session) -> tuple[bool, int]:
    """Verify hash-chain integrity across all hash-chained audit records."""
    rows = list(
        db.scalars(
            select(AuditLog)
            .where(AuditLog.entry_hash.is_not(None))
            .order_by(AuditLog.id.asc())
        ).all()
    )
    expected_prev = GENESIS_HASH
    for row in rows:
        if row.previous_hash != expected_prev:
            return False, row.id
        expected_hash = compute_audit_entry_hash(
            previous_hash=expected_prev,
            created_at=row.created_at,
            user_id=row.user_id,
            actor_email=row.actor_email,
            document_id=row.document_id,
            event_type=row.event_type,
            outcome=row.outcome,
            details=row.details,
            ip_address=row.ip_address,
        )
        if row.entry_hash != expected_hash:
            return False, row.id
        expected_prev = row.entry_hash
    return True, len(rows)
