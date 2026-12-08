"""Safe server-side encrypted file validation and storage helpers."""

from io import BytesIO
import json
from pathlib import Path
import re
import uuid
import zipfile

from fastapi import HTTPException, status

from app.core.config import settings

_STORED_NAME_RE = re.compile(r"^[0-9a-f]{32}\.enc$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")

_ALLOWED_MIME_BY_EXT: dict[str, set[str]] = {
    ".pdf": {"application/pdf", "application/x-pdf", "application/octet-stream"},
    ".txt": {"text/plain", "application/octet-stream"},
    ".md": {"text/markdown", "text/x-markdown", "text/plain", "application/octet-stream"},
    ".csv": {"text/csv", "application/csv", "text/plain", "application/vnd.ms-excel", "application/octet-stream"},
    ".json": {"application/json", "text/json", "text/plain", "application/octet-stream"},
    ".doc": {"application/msword", "application/octet-stream"},
    ".docx": {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/octet-stream",
    },
    ".xls": {"application/vnd.ms-excel", "application/octet-stream"},
    ".xlsx": {
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/octet-stream",
    },
    ".png": {"image/png", "application/octet-stream"},
    ".jpg": {"image/jpeg", "image/pjpeg", "application/octet-stream"},
    ".jpeg": {"image/jpeg", "image/pjpeg", "application/octet-stream"},
}

_FORBIDDEN_BINARY_PREFIXES: tuple[bytes, ...] = (
    b"MZ",  # Windows PE/EXE/DLL
    b"\x7fELF",  # ELF executable
    b"\xca\xfe\xba\xbe",  # Mach-O / Java class
    b"\xcf\xfa\xed\xfe",  # Mach-O
    b"%PDF-",
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    b"PK\x03\x04",
    b"Rar!",
    b"\x1f\x8b\x08",  # gzip
)

_OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


def sanitize_filename(raw_filename: str | None) -> str:
    """Return a safe single-segment display filename without path traversal characters."""
    if not raw_filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A valid filename is required.",
        )
    if ".." in raw_filename.replace("\\", "/").split("/"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid filename.",
        )
    basename = raw_filename.replace("\\", "/").split("/")[-1]
    cleaned = _CONTROL_CHARS_RE.sub("", basename).strip()
    if not cleaned or cleaned in {".", ".."} or cleaned.startswith("."):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid filename.",
        )
    if len(cleaned) > 255:
        stem = Path(cleaned).stem[:220]
        suffix = Path(cleaned).suffix[:30]
        cleaned = f"{stem}{suffix}"
    return cleaned


def _validate_mime_type(ext: str, content_type: str | None) -> None:
    if not content_type:
        return
    normalized = content_type.split(";", 1)[0].strip().lower()
    if not normalized:
        return
    allowed_mimes = _ALLOWED_MIME_BY_EXT.get(ext, set())
    if normalized not in allowed_mimes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"MIME type '{normalized}' is not valid for '{ext}' files.",
        )


def _validate_text_payload(ext: str, content: bytes) -> None:
    if b"\x00" in content:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"File content does not match expected '{ext}' text format.",
        )
    if any(content.startswith(prefix) for prefix in _FORBIDDEN_BINARY_PREFIXES):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"File signature does not match '{ext}' text format.",
        )
    try:
        decoded = content.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Text file '{ext}' must be valid UTF-8.",
        ) from None

    # Reject unexpected non-whitespace ASCII control characters.
    for ch in decoded[:8192]:
        code = ord(ch)
        if code < 32 and ch not in ("\n", "\r", "\t"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"File content contains invalid control characters for '{ext}'.",
            )

    if ext == ".json":
        try:
            json.loads(decoded)
        except json.JSONDecodeError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="JSON file content is not valid JSON.",
            ) from None


def _validate_ooxml_zip(ext: str, content: bytes, required_prefix: str) -> None:
    if not content.startswith(b"PK\x03\x04"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"File signature does not match '{ext}' document format.",
        )
    try:
        with zipfile.ZipFile(BytesIO(content), "r") as zf:
            names = set(zf.namelist())
    except zipfile.BadZipFile:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Corrupted or invalid '{ext}' container.",
        ) from None

    if "[Content_Types].xml" not in names or not any(
        name.startswith(required_prefix) for name in names
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Uploaded archive is not a valid '{ext}' document.",
        )


def _validate_file_signature(ext: str, content: bytes) -> None:
    if ext == ".pdf":
        if not content.startswith(b"%PDF-"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="File signature does not match a valid PDF document.",
            )
    elif ext == ".png":
        if not content.startswith(b"\x89PNG\r\n\x1a\n"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="File signature does not match a valid PNG image.",
            )
    elif ext in {".jpg", ".jpeg"}:
        if not content.startswith(b"\xff\xd8\xff"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="File signature does not match a valid JPEG image.",
            )
    elif ext in {".doc", ".xls"}:
        if not content.startswith(_OLE2_MAGIC):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"File signature does not match a valid '{ext}' document.",
            )
    elif ext == ".docx":
        _validate_ooxml_zip(ext, content, "word/")
    elif ext == ".xlsx":
        _validate_ooxml_zip(ext, content, "xl/")
    elif ext in {".txt", ".md", ".csv", ".json"}:
        _validate_text_payload(ext, content)


def validate_upload_file(
    filename: str,
    content: bytes,
    content_type: str | None = None,
) -> str:
    """Validate filename, extension, MIME type, file signature, and byte size limits."""
    safe_name = sanitize_filename(filename)
    ext = Path(safe_name).suffix.lower()
    if ext not in settings.allowed_extensions:
        allowed = ", ".join(settings.allowed_extensions)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported file type '{ext or 'none'}'. Allowed extensions: {allowed}",
        )
    if len(content) == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Empty files cannot be uploaded.",
        )
    if len(content) > settings.max_upload_size_bytes:
        max_mb = settings.max_upload_size_bytes // (1024 * 1024)
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"File exceeds the maximum allowed size of {max_mb} MB.",
        )

    _validate_mime_type(ext, content_type)
    _validate_file_signature(ext, content)
    return safe_name


def generate_stored_filename() -> str:
    """Generate a non-guessable server-side encrypted storage filename."""
    return f"{uuid.uuid4().hex}.enc"


def resolve_safe_storage_path(stored_filename: str, storage_dir: Path | None = None) -> Path:
    """Resolve an encrypted file path safely inside the configured encrypted storage directory."""
    if not _STORED_NAME_RE.match(stored_filename):
        raise ValueError("Invalid stored filename format.")
    base_dir = (storage_dir or settings.encrypted_storage_dir).resolve()
    base_dir.mkdir(parents=True, exist_ok=True)
    target = (base_dir / stored_filename).resolve()
    if target.parent != base_dir:
        raise ValueError("Resolved path escapes encrypted storage directory.")
    return target


def write_encrypted_bytes(
    stored_filename: str, data: bytes, storage_dir: Path | None = None
) -> Path:
    """Write encrypted ciphertext bytes safely using a temporary file and atomic rename."""
    target = resolve_safe_storage_path(stored_filename, storage_dir=storage_dir)
    if target.exists():
        raise FileExistsError("Encrypted storage filename collision.")
    tmp_target = target.with_name(f".{stored_filename}.{uuid.uuid4().hex}.tmp")
    try:
        with tmp_target.open("xb") as fh:
            fh.write(data)
            fh.flush()
        tmp_target.replace(target)
    except Exception:
        tmp_target.unlink(missing_ok=True)
        raise
    return target


def read_encrypted_bytes(stored_filename: str, storage_dir: Path | None = None) -> bytes:
    """Read encrypted ciphertext bytes from encrypted storage."""
    target = resolve_safe_storage_path(stored_filename, storage_dir=storage_dir)
    return target.read_bytes()


def stage_delete_encrypted_file(
    stored_filename: str, storage_dir: Path | None = None
) -> Path | None:
    """Rename an encrypted file to a staging path prior to committing DB deletion."""
    target = resolve_safe_storage_path(stored_filename, storage_dir=storage_dir)
    if not target.exists():
        return None
    staged = target.with_name(f".{stored_filename}.{uuid.uuid4().hex}.deleting")
    target.replace(staged)
    return staged


def restore_staged_encrypted_file(
    staged_path: Path | None, stored_filename: str, storage_dir: Path | None = None
) -> None:
    """Restore a staged deletion file if database commit failed."""
    if staged_path is None or not staged_path.exists():
        return
    target = resolve_safe_storage_path(stored_filename, storage_dir=storage_dir)
    if not target.exists():
        staged_path.replace(target)


def finalize_staged_delete(staged_path: Path | None) -> None:
    """Permanently unlink a staged encrypted file after database commit succeeds."""
    if staged_path is not None:
        staged_path.unlink(missing_ok=True)


def delete_encrypted_file(stored_filename: str, storage_dir: Path | None = None) -> None:
    """Delete an encrypted file if present on disk."""
    target = resolve_safe_storage_path(stored_filename, storage_dir=storage_dir)
    target.unlink(missing_ok=True)
