"""Controlled master key rotation service for rewrapping existing document DEKs."""

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.document import Document
from app.security.crypto import TamperDetectionError, rewrap_document_dek


@dataclass(frozen=True)
class KeyRotationReport:
    """Non-secret summary returned after a key-rotation run."""

    target_version: int
    dry_run: bool
    total_examined: int
    rotated: int
    already_at_target: int
    failed: int


def rotate_master_keys(
    db: Session,
    *,
    target_version: int,
    dry_run: bool = False,
) -> KeyRotationReport:
    """Rewrap document DEKs from old master KEK versions to `target_version` safely.

    Never touches `.enc` ciphertext files on disk, never prints keys, and never
    discards old keys automatically.
    """
    key_map = settings.get_master_key_map()
    if target_version not in key_map:
        raise RuntimeError(
            f"Target master key version {target_version} is not configured."
        )
    new_master_key = key_map[target_version]

    docs = list(db.scalars(select(Document).order_by(Document.id.asc())).all())
    missing_versions = sorted(
        {doc.kek_version for doc in docs if doc.kek_version != target_version and doc.kek_version not in key_map}
    )
    if missing_versions:
        raise RuntimeError(
            f"Missing required legacy master key version(s): {missing_versions}"
        )

    rotated = 0
    already_at_target = 0
    failed = 0

    for doc in docs:
        if doc.kek_version == target_version:
            already_at_target += 1
            continue

        old_version = doc.kek_version
        old_master_key = key_map[old_version]
        try:
            new_wrapped, new_nonce, new_salt, new_ver = rewrap_document_dek(
                wrapped_dek=doc.wrapped_dek,
                wrap_nonce=doc.wrap_nonce,
                kek_salt=doc.kek_salt,
                owner_id=doc.owner_id,
                stored_filename=doc.stored_filename,
                old_master_key=old_master_key,
                old_kek_version=old_version,
                new_master_key=new_master_key,
                new_kek_version=target_version,
            )
            if not dry_run:
                doc.wrapped_dek = new_wrapped
                doc.wrap_nonce = new_nonce
                doc.kek_salt = new_salt
                doc.kek_version = new_ver
                db.commit()
            rotated += 1
        except (TamperDetectionError, Exception):
            db.rollback()
            failed += 1

    return KeyRotationReport(
        target_version=target_version,
        dry_run=dry_run,
        total_examined=len(docs),
        rotated=rotated,
        already_at_target=already_at_target,
        failed=failed,
    )
