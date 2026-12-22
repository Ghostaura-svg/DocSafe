"""AES-128-GCM document encryption, per-document DEK wrapping, and key rotation."""

from dataclasses import dataclass
import hashlib
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ALGORITHM_AES_128_GCM = "AES-128-GCM"
NONCE_SIZE_BYTES = 12
SALT_SIZE_BYTES = 16
DEK_SIZE_BYTES = 16
MASTER_SECRET_BYTES = 32  # Input to HKDF, never used directly as an AES key.
GCM_TAG_BYTES = 16


def _wrapping_size(wrapped_dek: bytes) -> int:
    # GCM appends a 16-byte tag. Older envelopes used 32-byte keys.
    size = len(wrapped_dek) - GCM_TAG_BYTES
    if size not in (DEK_SIZE_BYTES, 32):
        raise TamperDetectionError("Invalid wrapped key length.")
    return size


class DocumentCryptoError(Exception):
    """Base error for document cryptographic operations."""


class TamperDetectionError(DocumentCryptoError):
    """Raised when AES-GCM authentication tag or integrity verification fails."""


@dataclass(frozen=True)
class EncryptedPayload:
    """Encrypted document bytes and non-secret cryptographic envelope metadata."""

    ciphertext: bytes
    nonce: bytes
    wrapped_dek: bytes
    wrap_nonce: bytes
    kek_salt: bytes
    sha256_plaintext: str
    algorithm: str = ALGORITHM_AES_128_GCM
    key_version: int = 1
    kek_version: int = 1


def _build_doc_aad(*, key_version: int, owner_id: int, stored_filename: str) -> bytes:
    return f"docusafe:doc:v{key_version}:owner:{owner_id}:file:{stored_filename}".encode("utf-8")


def _build_wrap_aad(*, kek_version: int, owner_id: int, stored_filename: str) -> bytes:
    return f"docusafe:dek:v{kek_version}:owner:{owner_id}:file:{stored_filename}".encode("utf-8")


def _derive_kek(
    *,
    master_key: bytes,
    kek_salt: bytes,
    owner_id: int,
    kek_version: int,
    size: int = DEK_SIZE_BYTES,
) -> bytes:
    if len(master_key) != MASTER_SECRET_BYTES:
        raise DocumentCryptoError("Master encryption key must be exactly 32 bytes.")
    if len(kek_salt) != SALT_SIZE_BYTES:
        raise DocumentCryptoError("Invalid key derivation salt length.")

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=size,
        salt=kek_salt,
        info=f"docusafe-dek-wrap-v{kek_version}:owner:{owner_id}".encode("utf-8"),
    )
    return hkdf.derive(master_key)


def encrypt_document_with_dek(
    plaintext: bytes,
    *,
    owner_id: int,
    stored_filename: str,
    master_key: bytes,
    key_version: int = 1,
    kek_version: int | None = None,
) -> tuple[EncryptedPayload, bytes]:
    """Encrypt document bytes and return (EncryptedPayload, ephemeral_128bit_dek)."""
    wrap_ver = kek_version if kek_version is not None else key_version
    sha256_plaintext = hashlib.sha256(plaintext).hexdigest()
    dek = AESGCM.generate_key(bit_length=DEK_SIZE_BYTES * 8)
    doc_nonce = os.urandom(NONCE_SIZE_BYTES)
    doc_aad = _build_doc_aad(
        key_version=key_version, owner_id=owner_id, stored_filename=stored_filename
    )
    ciphertext = AESGCM(dek).encrypt(doc_nonce, plaintext, doc_aad)

    kek_salt = os.urandom(SALT_SIZE_BYTES)
    wrap_nonce = os.urandom(NONCE_SIZE_BYTES)
    kek = _derive_kek(
        master_key=master_key,
        kek_salt=kek_salt,
        owner_id=owner_id,
        kek_version=wrap_ver,
    )
    wrap_aad = _build_wrap_aad(
        kek_version=wrap_ver, owner_id=owner_id, stored_filename=stored_filename
    )
    wrapped_dek = AESGCM(kek).encrypt(wrap_nonce, dek, wrap_aad)

    payload = EncryptedPayload(
        ciphertext=ciphertext,
        nonce=doc_nonce,
        wrapped_dek=wrapped_dek,
        wrap_nonce=wrap_nonce,
        kek_salt=kek_salt,
        sha256_plaintext=sha256_plaintext,
        algorithm=ALGORITHM_AES_128_GCM,
        key_version=key_version,
        kek_version=wrap_ver,
    )
    return payload, dek


def encrypt_document(
    plaintext: bytes,
    *,
    owner_id: int,
    stored_filename: str,
    master_key: bytes,
    key_version: int = 1,
    kek_version: int | None = None,
) -> EncryptedPayload:
    """Encrypt document bytes with a fresh 128-bit DEK and wrap the DEK with a derived KEK."""
    payload, _ = encrypt_document_with_dek(
        plaintext,
        owner_id=owner_id,
        stored_filename=stored_filename,
        master_key=master_key,
        key_version=key_version,
        kek_version=kek_version,
    )
    return payload


def decrypt_document(
    *,
    ciphertext: bytes,
    nonce: bytes,
    wrapped_dek: bytes,
    wrap_nonce: bytes,
    kek_salt: bytes,
    owner_id: int,
    stored_filename: str,
    master_key: bytes,
    key_version: int = 1,
    kek_version: int | None = None,
    expected_sha256: str | None = None,
) -> bytes:
    """Unwrap the DEK and authenticate AES-GCM ciphertext, including older envelopes."""
    wrap_ver = kek_version if kek_version is not None else key_version
    if len(nonce) != NONCE_SIZE_BYTES or len(wrap_nonce) != NONCE_SIZE_BYTES:
        raise TamperDetectionError("Invalid nonce size for encrypted document.")
    if len(kek_salt) != SALT_SIZE_BYTES:
        raise TamperDetectionError("Invalid key derivation salt size.")

    kek = _derive_kek(
        size=_wrapping_size(wrapped_dek),
        master_key=master_key,
        kek_salt=kek_salt,
        owner_id=owner_id,
        kek_version=wrap_ver,
    )
    wrap_aad = _build_wrap_aad(
        kek_version=wrap_ver, owner_id=owner_id, stored_filename=stored_filename
    )
    try:
        dek = AESGCM(kek).decrypt(wrap_nonce, wrapped_dek, wrap_aad)
    except InvalidTag as exc:
        raise TamperDetectionError("Document key verification failed.") from exc

    doc_aad = _build_doc_aad(
        key_version=key_version, owner_id=owner_id, stored_filename=stored_filename
    )
    try:
        plaintext = AESGCM(dek).decrypt(nonce, ciphertext, doc_aad)
    except InvalidTag as exc:
        raise TamperDetectionError(
            "Document ciphertext authentication failed; data may have been modified."
        ) from exc

    if expected_sha256 is not None:
        actual_sha256 = hashlib.sha256(plaintext).hexdigest()
        if actual_sha256 != expected_sha256:
            raise TamperDetectionError("Decrypted document digest mismatch.")

    return plaintext


def rewrap_document_dek(
    *,
    wrapped_dek: bytes,
    wrap_nonce: bytes,
    kek_salt: bytes,
    owner_id: int,
    stored_filename: str,
    old_master_key: bytes,
    old_kek_version: int,
    new_master_key: bytes,
    new_kek_version: int,
) -> tuple[bytes, bytes, bytes, int]:
    """Unwrap an existing DEK under an old master KEK and rewrap it under a new master KEK."""
    if len(wrap_nonce) != NONCE_SIZE_BYTES or len(kek_salt) != SALT_SIZE_BYTES:
        raise TamperDetectionError("Invalid wrapping metadata for key rotation.")

    key_size = _wrapping_size(wrapped_dek)
    old_kek = _derive_kek(
        size=key_size,
        master_key=old_master_key,
        kek_salt=kek_salt,
        owner_id=owner_id,
        kek_version=old_kek_version,
    )
    old_aad = _build_wrap_aad(
        kek_version=old_kek_version, owner_id=owner_id, stored_filename=stored_filename
    )
    try:
        dek = AESGCM(old_kek).decrypt(wrap_nonce, wrapped_dek, old_aad)
    except InvalidTag as exc:
        raise TamperDetectionError("Unable to unwrap DEK with configured old master key.") from exc

    new_salt = os.urandom(SALT_SIZE_BYTES)
    new_wrap_nonce = os.urandom(NONCE_SIZE_BYTES)
    new_kek = _derive_kek(
        size=key_size,
        master_key=new_master_key,
        kek_salt=new_salt,
        owner_id=owner_id,
        kek_version=new_kek_version,
    )
    new_aad = _build_wrap_aad(
        kek_version=new_kek_version, owner_id=owner_id, stored_filename=stored_filename
    )
    new_wrapped_dek = AESGCM(new_kek).encrypt(new_wrap_nonce, dek, new_aad)
    return new_wrapped_dek, new_wrap_nonce, new_salt, new_kek_version
