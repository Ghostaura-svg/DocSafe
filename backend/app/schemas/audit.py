"""Pydantic schemas for security audit log entries."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict


class AuditLogResponse(BaseModel):
    """Safe audit log entry visible to the authenticated user."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    event_type: str
    outcome: str
    document_id: int | None
    details: str | None
    ip_address: str | None
    created_at: datetime


class AuditLogListResponse(BaseModel):
    """List wrapper for user audit events."""

    items: list[AuditLogResponse]
    total: int
