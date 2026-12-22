# DocuSafe — System Architecture, Security Design & Operations Guide

## 1. System Architecture

```mermaid
flowchart LR
    User["User Browser\nReact 19 + Vite + Tailwind\n(http://localhost:5173)"] -->|REST JSON / Multipart + Bearer JWT| API["FastAPI Backend\n(http://127.0.0.1:8000)"]
    API --> RL["Auth Rate Limiter\n& JWT Revocation"]
    API --> Val["File Signature &\nMIME Validation"]
    API --> Crypto["AES-128-GCM +\nHKDF-SHA256 Crypto"]
    API --> Audit["Append-Only Hash-Chained\nAudit Service"]
    API -->|SQLAlchemy 2.0 + psycopg| DB[("PostgreSQL 17\ndocusafe_db")]
    Crypto -->|Encrypted <uuid>.enc| Disk[("storage/encrypted/")]
```

---

## 2. Database Schema & ERD

```mermaid
erDiagram
    USERS ||--o{ DOCUMENTS : owns
    USERS ||--o{ AUDIT_LOGS : triggers
    USERS ||--o{ REVOKED_TOKENS : revokes

    USERS {
        int id PK
        varchar full_name
        varchar email UK
        varchar password_hash
        boolean is_active
        timestamptz created_at
        timestamptz updated_at
    }

    DOCUMENTS {
        int id PK
        int owner_id FK
        varchar original_filename
        varchar stored_filename UK
        varchar content_type
        bigint file_size
        bigint encrypted_size
        varchar sha256_plaintext
        varchar encryption_algorithm
        int key_version
        int kek_version
        bytea nonce
        bytea wrapped_dek
        bytea wrap_nonce
        bytea kek_salt
        timestamptz created_at
        timestamptz updated_at
    }

    AUDIT_LOGS {
        int id PK
        int user_id FK
        varchar actor_email
        int document_id
        varchar event_type
        varchar outcome
        varchar details
        varchar ip_address
        varchar previous_hash
        varchar entry_hash
        timestamptz created_at
    }

    REVOKED_TOKENS {
        int id PK
        varchar jti UK
        int user_id FK
        timestamptz expires_at
        timestamptz revoked_at
    }
```

---

## 3. Authentication, Rate Limiting & Session Management

- **Password Storage:** `backend/app/security/passwords.py` hashes passwords with **Argon2id** (`Type.ID`, `time_cost=3`, `memory_cost=65536`, `parallelism=4`).
- **Rate Limiting:** `backend/app/security/rate_limit.py` protects `POST /api/auth/register` (per-IP window) and `POST /api/auth/login` (per-IP window + per-`(IP, normalized_email)` failed-attempt window). Exceeding limits returns `HTTP 429` with `Retry-After` and a generic error message without revealing whether an email exists. Successful login clears the `(IP, email)` failure bucket.
  - *Limitation:* The limiter uses per-process in-memory state. Multi-worker production deployments should enforce limits at a reverse proxy (e.g., Nginx) or shared store.
- **JWT Sessions & Revocation:** `backend/app/security/jwt.py` issues 60-minute `HS256` tokens (`sub`, `email`, `type="access"`, `iat`, `exp`, `jti`). `get_current_user` in `dependencies.py` rejects tokens whose `jti` is in `revoked_tokens` or whose user is inactive. `POST /api/auth/logout` revokes the active `jti`.
- **JWT Secret Rotation:** Updating `JWT_SECRET_KEY` in `backend/.env` and restarting the backend invalidates previously signed tokens (users simply re-authenticate).
- **Frontend Token Storage:** The SPA stores the JWT in `sessionStorage` (cleared when the tab closes). For internet-facing production deployments over HTTPS, migrate token delivery to `HttpOnly`, `Secure`, `SameSite=Lax` cookies to mitigate XSS token theft.

---

## 4. File Validation & Storage Reliability

- **Validation (`backend/app/services/storage_service.py`):**
  - Enforces allowed extensions (`.pdf`, `.txt`, `.md`, `.csv`, `.json`, `.doc`, `.docx`, `.xls`, `.xlsx`, `.png`, `.jpg`, `.jpeg`), non-empty files, and max `10 MB` (`MAX_UPLOAD_SIZE_BYTES`).
  - Rejects path traversal (`..`, Windows/POSIX separators, control chars, leading `.`).
  - Validates MIME compatibility against `_ALLOWED_MIME_BY_EXT` without trusting `Content-Type` alone.
  - Verifies magic bytes / container structures: `%PDF-` (`.pdf`), `\x89PNG\r\n\x1a\n` (`.png`), `\xff\xd8\xff` (`.jpg`/`.jpeg`), OLE2 (`\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1` for `.doc`/`.xls`), OOXML ZIP structure (`[Content_Types].xml` + `word/` or `xl/` for `.docx`/`.xlsx`), and UTF-8 / control-char / executable-header / `json.loads` checks for text formats.
- **Upload Reliability:** Validation and encryption complete before touching disk. Ciphertext is written via `.tmp` + atomic `replace()`. If database commit fails, `delete_encrypted_file()` cleans up the new `.enc` file.
- **Download Reliability:** Handles missing `.enc` files (`404`), missing master key version (`503`), and `InvalidTag` / nonce / SHA-256 mismatches (`422` + `TAMPER_DETECTED`).
- **Deletion Reliability:** Ownership is checked first, then the `.enc` file is staged (`.deleting`), `documents` row deletion + `DOCUMENT_DELETED` audit log are committed, and the staged file is unlinked (restored if DB commit fails).

---

## 5. Cryptography & Master Key Management / Rotation

### Initial Setup & Versioned Keys
- `MASTER_ENCRYPTION_KEY` in `backend/.env` is key version `1` (32-byte URL-safe base64).
- Existing files retain their original key sizes during decryption and key rotation. Keep the configured master secrets for those files.
- Each new document has a unique 128-bit DEK and 12-byte `nonce`. Document ciphertext AAD binds `(key_version, owner_id, stored_filename)`.
- DEK wrapping uses a 128-bit KEK derived via `HKDF-SHA256(master_key[kek_version], salt=kek_salt, info=f"docusafe-dek-wrap-v{kek_version}:owner:{owner_id}")`.
- **Backward Compatibility:** `key_version` records the document ciphertext AAD version (`1` for existing files), while `kek_version` tracks which master key version wrapped the DEK. Rotating `kek_version` from `1` to `2` rewraps only `wrapped_dek`, `wrap_nonce`, `kek_salt`, and `kek_version` in PostgreSQL without modifying `.enc` files on disk.

### Key Rotation Procedure
1. Generate a new 32-byte URL-safe base64 key and keep `MASTER_ENCRYPTION_KEY` (v1) in `backend/.env`:
   ```env
   MASTER_ENCRYPTION_KEY=<existing-v1-key>
   MASTER_ENCRYPTION_KEYS=2:<new-v2-base64-key>
   ACTIVE_MASTER_KEY_VERSION=2
   ```
2. Preview rotation safely: `python -m app.cli.rotate_keys --target-version 2 --dry-run`
3. Execute rotation: `python -m app.cli.rotate_keys --target-version 2`
4. Verify all documents show `failed=0` and can be downloaded before ever retiring v1.
5. **If Master Key Is Lost:** Existing documents wrapped under that unrecoverable key version **cannot be decrypted** because DEKs are encrypted with AES-128-GCM under the derived KEK. Always back up keys separately.

---

## 6. Append-Only Audit Log Protection

- **ORM Guard:** `AuditLogImmutabilityError` listener in `backend/app/models/audit_log.py` blocks `session.dirty` updates and `session.deleted` removals on `AuditLog`.
- **PostgreSQL Trigger:** Alembic migration `e458ef347529` installs `trg_prevent_audit_log_mutation` (`BEFORE UPDATE OR DELETE ON audit_logs`) raising an exception on SQL updates or deletes. *(Note: A privileged PostgreSQL superuser/owner can modify triggers; this prevents application-level tampering and accidental SQL mutations rather than claiming absolute invulnerability against a DBA.)*
- **Hash Chaining:** New records compute SHA-256 `entry_hash` chained via `previous_hash` (legacy rows created before migration `e458ef347529` keep `NULL` hashes and remain preserved). `verify_audit_chain(db)` validates chain integrity.

---

## 7. Backup & Recovery Procedure

Keep database backups, encrypted `.enc` files, and `backend/.env` master keys in **separate** secure locations. Never embed `MASTER_ENCRYPTION_KEY` inside database or file backups.

1. **PostgreSQL Backup:**
   ```powershell
   pg_dump -U docusafe_user -h localhost -F c -f docusafe_db_backup.dump docusafe_db
   ```
2. **Encrypted Storage Backup:** Copy `D:\Ab-Rehman\DocSafe\storage\encrypted\*.enc` to secure backup storage.
3. **Key Backup:** Store `MASTER_ENCRYPTION_KEY` / `MASTER_ENCRYPTION_KEYS` in an offline password manager or hardware-backed secret vault (separate from DB/file backups).
4. **Restore & Verify:**
   - Restore PostgreSQL (`pg_restore -U docusafe_user -d docusafe_db --clean --if-exists docusafe_db_backup.dump`), restore `storage/encrypted/`, restore `backend/.env`, start the API, and verify download/decryption of a known test document.
