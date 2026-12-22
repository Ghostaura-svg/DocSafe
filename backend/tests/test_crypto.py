"""Unit tests for Argon2id, AES-128-GCM cryptography, failure cases, and key rotation."""

import base64
import os

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.document import Document
from app.models.user import User
from app.security.crypto import (
    TamperDetectionError,
    decrypt_document,
    encrypt_document,
    rewrap_document_dek,
)
from app.security.passwords import hash_password, verify_password
from app.services.key_rotation_service import rotate_master_keys


def test_argon2id_password_hashing_and_verification() -> None:
    hashed = hash_password("SecurePass123")
    assert hashed.startswith("$argon2id$")
    assert "SecurePass123" not in hashed
    assert verify_password(hashed, "SecurePass123") is True
    assert verify_password(hashed, "WrongPass123") is False
    assert verify_password("invalid-hash", "SecurePass123") is False


def test_aes_gcm_encrypt_decrypt_roundtrip_and_unique_nonces() -> None:
    master_key = os.urandom(32)
    plaintext = b"Top secret academic document content for DocuSafe."

    first = encrypt_document(
        plaintext,
        owner_id=1,
        stored_filename="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.enc",
        master_key=master_key,
    )
    second = encrypt_document(
        plaintext,
        owner_id=1,
        stored_filename="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.enc",
        master_key=master_key,
    )

    assert first.algorithm == "AES-128-GCM"
    assert len(first.wrapped_dek) == 16 + 16  # 128-bit key and authentication tag
    assert first.ciphertext != plaintext
    assert b"Top secret" not in first.ciphertext
    assert first.nonce != second.nonce
    assert first.wrap_nonce != second.wrap_nonce
    assert first.kek_salt != second.kek_salt
    assert first.wrapped_dek != second.wrapped_dek

    recovered = decrypt_document(
        ciphertext=first.ciphertext,
        nonce=first.nonce,
        wrapped_dek=first.wrapped_dek,
        wrap_nonce=first.wrap_nonce,
        kek_salt=first.kek_salt,
        owner_id=1,
        stored_filename="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.enc",
        master_key=master_key,
        expected_sha256=first.sha256_plaintext,
    )
    assert recovered == plaintext


def test_aes_gcm_rejects_tampered_ciphertext_and_tag() -> None:
    master_key = os.urandom(32)
    payload = encrypt_document(
        b"Integrity protected bytes",
        owner_id=7,
        stored_filename="cccccccccccccccccccccccccccccccc.enc",
        master_key=master_key,
    )

    # Flip ciphertext byte
    tampered_ct = bytearray(payload.ciphertext)
    tampered_ct[0] ^= 0xFF
    with pytest.raises(TamperDetectionError):
        decrypt_document(
            ciphertext=bytes(tampered_ct),
            nonce=payload.nonce,
            wrapped_dek=payload.wrapped_dek,
            wrap_nonce=payload.wrap_nonce,
            kek_salt=payload.kek_salt,
            owner_id=7,
            stored_filename="cccccccccccccccccccccccccccccccc.enc",
            master_key=master_key,
        )

    # Flip authentication tag byte (last 16 bytes)
    tampered_tag = bytearray(payload.ciphertext)
    tampered_tag[-1] ^= 0x01
    with pytest.raises(TamperDetectionError):
        decrypt_document(
            ciphertext=bytes(tampered_tag),
            nonce=payload.nonce,
            wrapped_dek=payload.wrapped_dek,
            wrap_nonce=payload.wrap_nonce,
            kek_salt=payload.kek_salt,
            owner_id=7,
            stored_filename="cccccccccccccccccccccccccccccccc.enc",
            master_key=master_key,
        )


def test_aes_gcm_rejects_wrong_key_version_corrupt_dek_and_aad_mismatch() -> None:
    master_key = os.urandom(32)
    wrong_key = os.urandom(32)
    payload = encrypt_document(
        b"Owner-bound ciphertext",
        owner_id=10,
        stored_filename="dddddddddddddddddddddddddddddddd.enc",
        master_key=master_key,
        key_version=1,
        kek_version=1,
    )

    # Wrong master key
    with pytest.raises(TamperDetectionError):
        decrypt_document(
            ciphertext=payload.ciphertext,
            nonce=payload.nonce,
            wrapped_dek=payload.wrapped_dek,
            wrap_nonce=payload.wrap_nonce,
            kek_salt=payload.kek_salt,
            owner_id=10,
            stored_filename="dddddddddddddddddddddddddddddddd.enc",
            master_key=wrong_key,
        )

    # Wrong document key_version (AAD mismatch)
    with pytest.raises(TamperDetectionError):
        decrypt_document(
            ciphertext=payload.ciphertext,
            nonce=payload.nonce,
            wrapped_dek=payload.wrapped_dek,
            wrap_nonce=payload.wrap_nonce,
            kek_salt=payload.kek_salt,
            owner_id=10,
            stored_filename="dddddddddddddddddddddddddddddddd.enc",
            master_key=master_key,
            key_version=2,
            kek_version=1,
        )

    # Wrong kek_version
    with pytest.raises(TamperDetectionError):
        decrypt_document(
            ciphertext=payload.ciphertext,
            nonce=payload.nonce,
            wrapped_dek=payload.wrapped_dek,
            wrap_nonce=payload.wrap_nonce,
            kek_salt=payload.kek_salt,
            owner_id=10,
            stored_filename="dddddddddddddddddddddddddddddddd.enc",
            master_key=master_key,
            key_version=1,
            kek_version=2,
        )

    # Corrupted wrapped_dek
    bad_dek = bytearray(payload.wrapped_dek)
    bad_dek[0] ^= 0xFF
    with pytest.raises(TamperDetectionError):
        decrypt_document(
            ciphertext=payload.ciphertext,
            nonce=payload.nonce,
            wrapped_dek=bytes(bad_dek),
            wrap_nonce=payload.wrap_nonce,
            kek_salt=payload.kek_salt,
            owner_id=10,
            stored_filename="dddddddddddddddddddddddddddddddd.enc",
            master_key=master_key,
        )

    # Corrupted wrap_nonce
    bad_wrap_nonce = bytearray(payload.wrap_nonce)
    bad_wrap_nonce[0] ^= 0xFF
    with pytest.raises(TamperDetectionError):
        decrypt_document(
            ciphertext=payload.ciphertext,
            nonce=payload.nonce,
            wrapped_dek=payload.wrapped_dek,
            wrap_nonce=bytes(bad_wrap_nonce),
            kek_salt=payload.kek_salt,
            owner_id=10,
            stored_filename="dddddddddddddddddddddddddddddddd.enc",
            master_key=master_key,
        )

    # Incorrect AAD (owner_id or stored_filename)
    with pytest.raises(TamperDetectionError):
        decrypt_document(
            ciphertext=payload.ciphertext,
            nonce=payload.nonce,
            wrapped_dek=payload.wrapped_dek,
            wrap_nonce=payload.wrap_nonce,
            kek_salt=payload.kek_salt,
            owner_id=11,
            stored_filename="dddddddddddddddddddddddddddddddd.enc",
            master_key=master_key,
        )


def test_master_key_rotation_preserves_ciphertext_and_handles_partial_failure(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = User(
        full_name="Rotation Owner",
        email="rotate@example.com",
        password_hash=hash_password("RotatePass1"),
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)

    v1_key = settings.get_master_key_bytes(1)
    plaintext_1 = b"Legacy v1 encrypted document content."
    payload_1 = encrypt_document(
        plaintext_1,
        owner_id=user.id,
        stored_filename="11111111111111111111111111111111.enc",
        master_key=v1_key,
        key_version=1,
        kek_version=1,
    )
    doc_good = Document(
        owner_id=user.id,
        original_filename="good.txt",
        stored_filename="11111111111111111111111111111111.enc",
        content_type="text/plain",
        file_size=len(plaintext_1),
        encrypted_size=len(payload_1.ciphertext),
        sha256_plaintext=payload_1.sha256_plaintext,
        encryption_algorithm=payload_1.algorithm,
        key_version=1,
        kek_version=1,
        nonce=payload_1.nonce,
        wrapped_dek=payload_1.wrapped_dek,
        wrap_nonce=payload_1.wrap_nonce,
        kek_salt=payload_1.kek_salt,
    )
    doc_corrupt = Document(
        owner_id=user.id,
        original_filename="corrupt.txt",
        stored_filename="22222222222222222222222222222222.enc",
        content_type="text/plain",
        file_size=10,
        encrypted_size=26,
        sha256_plaintext="a" * 64,
        encryption_algorithm="AES-128-GCM",
        key_version=1,
        kek_version=1,
        nonce=os.urandom(12),
        wrapped_dek=os.urandom(32),  # corrupt wrapped DEK
        wrap_nonce=os.urandom(12),
        kek_salt=os.urandom(16),
    )
    db_session.add_all([doc_good, doc_corrupt])
    db_session.commit()

    v2_key = os.urandom(32)
    v2_b64 = base64.urlsafe_b64encode(v2_key).decode("ascii")
    monkeypatch.setattr(settings, "master_encryption_keys", f"2:{v2_b64}")

    dry_report = rotate_master_keys(db_session, target_version=2, dry_run=True)
    assert dry_report.rotated == 1
    assert dry_report.failed == 1
    db_session.refresh(doc_good)
    assert doc_good.kek_version == 1

    commit_report = rotate_master_keys(db_session, target_version=2, dry_run=False)
    assert commit_report.rotated == 1
    assert commit_report.failed == 1
    db_session.refresh(doc_good)
    db_session.refresh(doc_corrupt)
    assert doc_good.kek_version == 2
    assert doc_good.key_version == 1  # Document ciphertext version untouched!
    assert doc_corrupt.kek_version == 1  # Failed doc left untouched!

    # Original ciphertext decrypts with v2 master key without touching .enc bytes.
    recovered = decrypt_document(
        ciphertext=payload_1.ciphertext,
        nonce=doc_good.nonce,
        wrapped_dek=doc_good.wrapped_dek,
        wrap_nonce=doc_good.wrap_nonce,
        kek_salt=doc_good.kek_salt,
        owner_id=user.id,
        stored_filename=doc_good.stored_filename,
        master_key=v2_key,
        key_version=doc_good.key_version,
        kek_version=doc_good.kek_version,
        expected_sha256=doc_good.sha256_plaintext,
    )
    assert recovered == plaintext_1


def test_legacy_envelope_remains_readable_after_rotation() -> None:
    # Recreate the previous on-disk format independently of the new write path.
    master, replacement, dek = (os.urandom(32) for _ in range(3))
    salt, nonce, wrap_nonce = os.urandom(16), os.urandom(12), os.urandom(12)
    kek = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=salt,
        info=b"docusafe-dek-wrap-v1:owner:7",
    ).derive(master)
    wrapped = AESGCM(kek).encrypt(
        wrap_nonce, dek, b"docusafe:dek:v1:owner:7:file:old.enc"
    )
    ciphertext = AESGCM(dek).encrypt(
        nonce, b"legacy file", b"docusafe:doc:v1:owner:7:file:old.enc"
    )
    envelope = dict(
        owner_id=7, stored_filename="old.enc", wrapped_dek=wrapped,
        wrap_nonce=wrap_nonce, kek_salt=salt,
    )
    assert decrypt_document(
        **envelope, ciphertext=ciphertext, nonce=nonce, master_key=master
    ) == b"legacy file"
    rotated, new_nonce, new_salt, version = rewrap_document_dek(
        **envelope, old_master_key=master, old_kek_version=1,
        new_master_key=replacement, new_kek_version=2,
    )
    assert decrypt_document(
        owner_id=7, stored_filename="old.enc", wrapped_dek=rotated,
        wrap_nonce=new_nonce, kek_salt=new_salt, ciphertext=ciphertext,
        nonce=nonce, master_key=replacement, kek_version=version,
    ) == b"legacy file"
