"""Security package exports."""

from app.security.crypto import (
    ALGORITHM_AES_256_GCM,
    DocumentCryptoError,
    EncryptedPayload,
    TamperDetectionError,
    decrypt_document,
    encrypt_document,
    rewrap_document_dek,
)
from app.security.dependencies import get_current_user, get_token_payload
from app.security.jwt import TokenValidationError, create_access_token, decode_access_token
from app.security.passwords import hash_password, needs_rehash, verify_password
from app.security.rate_limit import SlidingWindowRateLimiter, auth_rate_limiter

__all__ = [
    "ALGORITHM_AES_256_GCM",
    "DocumentCryptoError",
    "EncryptedPayload",
    "SlidingWindowRateLimiter",
    "TamperDetectionError",
    "TokenValidationError",
    "auth_rate_limiter",
    "create_access_token",
    "decode_access_token",
    "decrypt_document",
    "encrypt_document",
    "get_current_user",
    "get_token_payload",
    "hash_password",
    "needs_rehash",
    "rewrap_document_dek",
    "verify_password",
]
