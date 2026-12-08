"""Service package exports."""

from app.services.audit_service import get_client_ip, record_audit_event, verify_audit_chain
from app.services.auth_service import (
    authenticate_user,
    logout_user,
    normalize_email,
    register_user,
)
from app.services.document_service import (
    delete_owned_document,
    download_owned_document,
    get_owned_document,
    list_user_documents,
    upload_document,
)
from app.services.key_rotation_service import KeyRotationReport, rotate_master_keys

__all__ = [
    "KeyRotationReport",
    "authenticate_user",
    "delete_owned_document",
    "download_owned_document",
    "get_client_ip",
    "get_owned_document",
    "list_user_documents",
    "logout_user",
    "normalize_email",
    "record_audit_event",
    "register_user",
    "rotate_master_keys",
    "upload_document",
    "verify_audit_chain",
]
