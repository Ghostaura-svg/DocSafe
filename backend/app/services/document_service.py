"""Encrypted document vault business logic, reliability guards, and ownership enforcement."""

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.document import Document
from app.models.user import User
from app.security.crypto import (
    DocumentCryptoError,
    TamperDetectionError,
    decrypt_document,
    encrypt_document,
)
from app.services.audit_service import record_audit_event
from app.services.storage_service import (
    delete_encrypted_file,
    finalize_staged_delete,
    generate_stored_filename,
    read_encrypted_bytes,
    restore_staged_encrypted_file,
    stage_delete_encrypted_file,
    validate_upload_file,
    write_encrypted_bytes,
)


def upload_document(
    db: Session,
    *,
    user: User,
    filename: str | None,
    content_type: str | None,
    content: bytes,
    ip_address: str | None = None,
) -> Document:
    """Validate, encrypt with AES-256-GCM, and store ciphertext (database or local disk)."""
    safe_name = validate_upload_file(filename or "", content, content_type=content_type)
    stored_filename = generate_stored_filename()
    active_kek_version = settings.active_master_key_version
    master_key = settings.get_master_key_bytes(active_kek_version)

    encrypted = encrypt_document(
        content,
        owner_id=user.id,
        stored_filename=stored_filename,
        master_key=master_key,
        key_version=1,
        kek_version=active_kek_version,
    )

    storage_mode = settings.storage_backend
    if storage_mode not in {"local", "database"}:
        raise RuntimeError(f"Unsupported STORAGE_BACKEND '{storage_mode}'.")

    wrote_local_file = False
    if storage_mode == "local":
        write_encrypted_bytes(stored_filename, encrypted.ciphertext)
        wrote_local_file = True

    safe_content_type = (content_type or "application/octet-stream").split(";", 1)[0].strip()[:127]
    if not safe_content_type:
        safe_content_type = "application/octet-stream"

    document = Document(
        owner_id=user.id,
        original_filename=safe_name,
        stored_filename=stored_filename,
        content_type=safe_content_type,
        file_size=len(content),
        encrypted_size=len(encrypted.ciphertext),
        sha256_plaintext=encrypted.sha256_plaintext,
        encryption_algorithm=encrypted.algorithm,
        key_version=encrypted.key_version,
        kek_version=encrypted.kek_version,
        nonce=encrypted.nonce,
        wrapped_dek=encrypted.wrapped_dek,
        wrap_nonce=encrypted.wrap_nonce,
        kek_salt=encrypted.kek_salt,
        encrypted_data=encrypted.ciphertext if storage_mode == "database" else None,
    )

    try:
        db.add(document)
        db.flush()
        record_audit_event(
            db,
            event_type="DOCUMENT_UPLOADED",
            outcome="SUCCESS",
            user_id=user.id,
            actor_email=user.email,
            document_id=document.id,
            details=f"Encrypted and stored '{safe_name}' ({len(content)} bytes)",
            ip_address=ip_address,
            commit=False,
        )
        db.commit()
        db.refresh(document)
    except Exception:
        db.rollback()
        if wrote_local_file:
            delete_encrypted_file(stored_filename)
        raise

    return document


def list_user_documents(db: Session, *, user: User) -> list[Document]:
    """Return all encrypted documents owned by the authenticated user."""
    stmt = (
        select(Document)
        .where(Document.owner_id == user.id)
        .order_by(Document.created_at.desc(), Document.id.desc())
    )
    return list(db.scalars(stmt).all())


def get_owned_document(
    db: Session,
    *,
    document_id: int,
    user: User,
    ip_address: str | None = None,
    action_name: str = "access",
) -> Document:
    """Fetch a document by ID and enforce owner-only authorization."""
    document = db.get(Document, document_id)
    if document is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document not found.",
        )

    if document.owner_id != user.id:
        record_audit_event(
            db,
            event_type="ACCESS_DENIED",
            outcome="DENIED",
            user_id=user.id,
            actor_email=user.email,
            document_id=document.id,
            details=f"Unauthorized attempt to {action_name} document {document.id}",
            ip_address=ip_address,
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to access this document.",
        )

    return document


def download_owned_document(
    db: Session,
    *,
    document_id: int,
    user: User,
    ip_address: str | None = None,
) -> tuple[Document, bytes]:
    """Authorize, read ciphertext, verify/decrypt AES-256-GCM data, and log download."""
    document = get_owned_document(
        db,
        document_id=document_id,
        user=user,
        ip_address=ip_address,
        action_name="download",
    )

    if document.encrypted_data is not None:
        ciphertext = document.encrypted_data
    else:
        try:
            ciphertext = read_encrypted_bytes(document.stored_filename)
        except (FileNotFoundError, ValueError, OSError):
            record_audit_event(
                db,
                event_type="DOCUMENT_DOWNLOAD_FAILED",
                outcome="FAILURE",
                user_id=user.id,
                actor_email=user.email,
                document_id=document.id,
                details="Encrypted storage object unavailable",
                ip_address=ip_address,
                commit=True,
            )
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Encrypted document file is unavailable.",
            ) from None

    try:
        master_key = settings.get_master_key_bytes(document.kek_version)
    except RuntimeError:
        record_audit_event(
            db,
            event_type="DOCUMENT_DOWNLOAD_FAILED",
            outcome="FAILURE",
            user_id=user.id,
            actor_email=user.email,
            document_id=document.id,
            details=f"Required master key version v{document.kek_version} is not configured",
            ip_address=ip_address,
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Encryption key version required for this document is currently unavailable.",
        ) from None

    try:
        plaintext = decrypt_document(
            ciphertext=ciphertext,
            nonce=document.nonce,
            wrapped_dek=document.wrapped_dek,
            wrap_nonce=document.wrap_nonce,
            kek_salt=document.kek_salt,
            owner_id=document.owner_id,
            stored_filename=document.stored_filename,
            master_key=master_key,
            key_version=document.key_version,
            kek_version=document.kek_version,
            expected_sha256=document.sha256_plaintext,
        )
    except (TamperDetectionError, DocumentCryptoError):
        record_audit_event(
            db,
            event_type="TAMPER_DETECTED",
            outcome="FAILURE",
            user_id=user.id,
            actor_email=user.email,
            document_id=document.id,
            details=f"AES-GCM integrity verification failed for '{document.original_filename}'",
            ip_address=ip_address,
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Document integrity verification failed. Encrypted data may have been tampered with.",
        ) from None

    record_audit_event(
        db,
        event_type="DOCUMENT_DOWNLOADED",
        outcome="SUCCESS",
        user_id=user.id,
        actor_email=user.email,
        document_id=document.id,
        details=f"Authorized decryption and download of '{document.original_filename}'",
        ip_address=ip_address,
        commit=True,
    )
    return document, plaintext


def delete_owned_document(
    db: Session,
    *,
    document_id: int,
    user: User,
    ip_address: str | None = None,
) -> None:
    """Authorize, stage file removal if local, delete metadata, log deletion, and cleanup."""
    document = get_owned_document(
        db,
        document_id=document_id,
        user=user,
        ip_address=ip_address,
        action_name="delete",
    )
    stored_filename = document.stored_filename
    original_filename = document.original_filename
    deleted_doc_id = document.id
    is_db_stored = document.encrypted_data is not None

    staged_path = None
    if not is_db_stored:
        try:
            staged_path = stage_delete_encrypted_file(stored_filename)
        except (ValueError, OSError):
            record_audit_event(
                db,
                event_type="DOCUMENT_DELETE_FAILED",
                outcome="FAILURE",
                user_id=user.id,
                actor_email=user.email,
                document_id=deleted_doc_id,
                details=f"Storage error while staging deletion for '{original_filename}'",
                ip_address=ip_address,
                commit=True,
            )
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Unable to delete encrypted storage file safely.",
            ) from None

    try:
        db.delete(document)
        record_audit_event(
            db,
            event_type="DOCUMENT_DELETED",
            outcome="SUCCESS",
            user_id=user.id,
            actor_email=user.email,
            document_id=deleted_doc_id,
            details=f"Deleted '{original_filename}'",
            ip_address=ip_address,
            commit=False,
        )
        db.commit()
    except Exception:
        db.rollback()
        if staged_path is not None:
            restore_staged_encrypted_file(staged_path, stored_filename)
        raise

    if staged_path is not None:
        finalize_staged_delete(staged_path)
