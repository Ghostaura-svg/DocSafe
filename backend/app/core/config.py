"""Load application settings from backend/.env and the process environment."""

import base64
import binascii
from dataclasses import dataclass, field
import os
from pathlib import Path

from dotenv import load_dotenv

BACKEND_DIR = Path(__file__).resolve().parents[2]
load_dotenv(BACKEND_DIR / ".env")

DEFAULT_ALLOWED_EXTENSIONS: tuple[str, ...] = (
    ".pdf",
    ".txt",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
)


def _resolve_storage_dir(raw_path: str) -> Path:
    candidate = Path(raw_path)
    if not candidate.is_absolute():
        candidate = (BACKEND_DIR / candidate).resolve()
    return candidate


def _decode_base64_key(raw: str, env_label: str) -> bytes:
    cleaned = raw.strip()
    if not cleaned or cleaned.startswith("replace-with-"):
        raise RuntimeError(
            f"{env_label} is not configured. Set a base64-encoded 32-byte key in backend/.env."
        )
    try:
        decoded = base64.urlsafe_b64decode(cleaned.encode("ascii"))
    except (ValueError, binascii.Error) as exc:
        raise RuntimeError(f"{env_label} must be valid URL-safe base64.") from exc
    if len(decoded) != 32:
        raise RuntimeError(f"{env_label} must decode to exactly 32 bytes (256 bits).")
    return decoded


def _parse_versioned_keys(raw: str) -> dict[int, str]:
    """Parse MASTER_ENCRYPTION_KEYS formatted as '2:<base64>,3:<base64>'."""
    mapping: dict[int, str] = {}
    for entry in raw.split(","):
        item = entry.strip()
        if not item:
            continue
        if ":" not in item:
            raise RuntimeError("MASTER_ENCRYPTION_KEYS entries must follow 'version:base64_key'.")
        ver_raw, key_raw = item.split(":", 1)
        try:
            ver = int(ver_raw.strip())
        except ValueError as exc:
            raise RuntimeError("MASTER_ENCRYPTION_KEYS version must be an integer.") from exc
        if ver < 1:
            raise RuntimeError("MASTER_ENCRYPTION_KEYS version must be >= 1.")
        mapping[ver] = key_raw.strip()
    return mapping


@dataclass
class Settings:
    """Typed settings used by the API, database engine, cryptography, and migrations."""

    app_name: str = field(default_factory=lambda: os.getenv("APP_NAME", "DocuSafe API"))
    app_env: str = field(default_factory=lambda: os.getenv("APP_ENV", "development"))
    database_url: str = field(
        default_factory=lambda: os.getenv(
            "DATABASE_URL", "postgresql+psycopg://localhost:5432/docusafe"
        )
    )
    cors_origins: list[str] = field(
        default_factory=lambda: [
            origin.strip()
            for origin in os.getenv("CORS_ORIGINS", "http://localhost:5173").split(",")
            if origin.strip()
        ]
    )
    encrypted_storage_dir: Path = field(
        default_factory=lambda: _resolve_storage_dir(
            os.getenv("ENCRYPTED_STORAGE_PATH", "../storage/encrypted")
        )
    )
    storage_backend: str = field(
        default_factory=lambda: os.getenv("STORAGE_BACKEND", "local").strip().lower()
    )
    max_upload_size_bytes: int = field(
        default_factory=lambda: int(os.getenv("MAX_UPLOAD_SIZE_BYTES", str(10 * 1024 * 1024)))
    )
    allowed_extensions: tuple[str, ...] = DEFAULT_ALLOWED_EXTENSIONS
    jwt_secret_key: str = field(default_factory=lambda: os.getenv("JWT_SECRET_KEY", ""))
    jwt_algorithm: str = field(default_factory=lambda: os.getenv("JWT_ALGORITHM", "HS256"))
    access_token_expire_minutes: int = field(
        default_factory=lambda: int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "60"))
    )
    master_encryption_key: str = field(
        default_factory=lambda: os.getenv("MASTER_ENCRYPTION_KEY", "")
    )
    master_encryption_keys: str = field(
        default_factory=lambda: os.getenv("MASTER_ENCRYPTION_KEYS", "")
    )
    active_master_key_version: int = field(
        default_factory=lambda: int(os.getenv("ACTIVE_MASTER_KEY_VERSION", "1"))
    )
    auth_rate_limit_window_seconds: int = field(
        default_factory=lambda: int(os.getenv("AUTH_RATE_LIMIT_WINDOW_SECONDS", "60"))
    )
    login_ip_rate_limit: int = field(
        default_factory=lambda: int(os.getenv("LOGIN_IP_RATE_LIMIT", "15"))
    )
    login_lockout_seconds: int = field(
        default_factory=lambda: max(1, int(os.getenv("LOGIN_LOCKOUT_SECONDS", "30")))
    )
    login_account_rate_limit: int = field(
        default_factory=lambda: int(os.getenv("LOGIN_ACCOUNT_RATE_LIMIT", "5"))
    )
    register_ip_rate_limit: int = field(
        default_factory=lambda: int(os.getenv("REGISTER_IP_RATE_LIMIT", "5"))
    )

    def get_jwt_secret(self) -> str:
        """Return validated JWT signing secret."""
        secret = self.jwt_secret_key.strip()
        if not secret or secret.startswith("replace-with-"):
            raise RuntimeError(
                "JWT_SECRET_KEY is not configured. Set a strong random secret in backend/.env."
            )
        return secret

    def get_master_key_map(self) -> dict[int, bytes]:
        """Return all configured master encryption key versions decoded to 32-byte keys."""
        keys: dict[int, bytes] = {}
        if self.master_encryption_key.strip():
            keys[1] = _decode_base64_key(self.master_encryption_key, "MASTER_ENCRYPTION_KEY")
        if self.master_encryption_keys.strip():
            for ver, raw_key in _parse_versioned_keys(self.master_encryption_keys).items():
                keys[ver] = _decode_base64_key(raw_key, f"MASTER_ENCRYPTION_KEYS[v{ver}]")
        if not keys:
            raise RuntimeError(
                "MASTER_ENCRYPTION_KEY is not configured. Set a base64-encoded 32-byte key in backend/.env."
            )
        return keys

    def get_master_key_bytes(self, key_version: int | None = None) -> bytes:
        """Return the 32-byte HKDF master secret for the requested version."""
        target_version = key_version if key_version is not None else self.active_master_key_version
        key_map = self.get_master_key_map()
        if target_version not in key_map:
            raise RuntimeError(
                f"Master encryption key version {target_version} is not configured."
            )
        return key_map[target_version]


settings = Settings()
