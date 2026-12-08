"""Pydantic schemas for encrypted document metadata responses."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict


class DocumentResponse(BaseModel):
    """Safe document metadata exposed to the document owner."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    original_filename: str
    content_type: str
    file_size: int
    encrypted_size: int
    sha256_plaintext: str
    encryption_algorithm: str
    key_version: int
    created_at: datetime
    updated_at: datetime


class DocumentListResponse(BaseModel):
    """List wrapper for a user's encrypted documents."""

    items: list[DocumentResponse]
    total: int
