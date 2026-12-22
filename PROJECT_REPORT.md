# DocuSafe — Password-Protected Secure Document Vault
**Complete Project Implementation, Security Upgrades, Architecture & Verification Report**

- **Project Folder:** `D:\Ab-Rehman\DocSafe`
- **Status:** Core Implementation, Security Hardening, Reliability Enhancements, Light SaaS Frontend, Automated Tests & Documentation Complete

---

## 1. Executive Summary

**DocuSafe** is a full-stack secure document vault web application built with **React 19 + Vite 6 + Tailwind CSS 3**, **FastAPI + Python 3.10.11**, and **PostgreSQL 17 + SQLAlchemy 2.0 + Alembic**. Every uploaded document is validated (extension, MIME type, magic bytes/container structure, and size), encrypted **before** reaching server storage using **AES-128-GCM** with a unique per-document 128-bit Data Encryption Key (**DEK**) and 12-byte nonce, and wrapped via **HKDF-SHA256** under a versioned master key. User authentication uses **Argon2id** password hashing, rate-limited registration/login, and **HS256 JWT** tokens with logout revocation. All security-relevant events are stored in an append-only, hash-chained audit trail.

---

## 2. Security Controls & Architecture Mapping

| Security Objective | Implemented Mechanism | Primary Source Files |
| :--- | :--- | :--- |
| **Confidentiality** | Per-document random 128-bit DEK + 12-byte nonce encrypted with **AES-128-GCM** before writing `<uuid>.enc` to `storage/encrypted/`. DEK wrapped via **HKDF-SHA256** (`MASTER_ENCRYPTION_KEY` + 16-byte `kek_salt` + `owner_id`). | `backend/app/security/crypto.py`, `backend/app/services/document_service.py` |
| **Integrity** | AES-128-GCM 16-byte authentication tag + AAD (`key_version`, `owner_id`, `stored_filename`) + plaintext **SHA-256** digest verification. Tampering returns `HTTP 422` and logs `TAMPER_DETECTED`. | `backend/app/security/crypto.py`, `backend/app/services/document_service.py` |
| **Authentication & Rate Limiting** | **Argon2id** (`Type.ID`) password hashing, sliding-window IP & per-(IP, email) login rate limiting (`HTTP 429`), signed **HS256 JWT** tokens (`60 min`), active-user check, and `revoked_tokens` (`POST /api/auth/logout`). | `backend/app/security/passwords.py`, `rate_limit.py`, `jwt.py`, `dependencies.py`, `backend/app/services/auth_service.py` |
| **File Validation** | Extension allow-list, 10 MB limit, path-traversal blocking, MIME compatibility check, and magic-byte/container inspection (`%PDF-`, PNG, JPEG, OLE2, OOXML ZIP, UTF-8/JSON). | `backend/app/services/storage_service.py` |
| **Authorization** | Backend ownership enforcement (`document.owner_id == current_user.id`) on metadata, download, and deletion (`HTTP 403` + `ACCESS_DENIED`). List and audit endpoints filter strictly by current user. | `backend/app/services/document_service.py`, `backend/app/routes/documents.py`, `audit.py` |
| **Accountability & Immutability** | Append-only `audit_logs` protected by SQLAlchemy `before_flush` ORM guard, PostgreSQL `BEFORE UPDATE OR DELETE` trigger (`trg_prevent_audit_log_mutation`), and SHA-256 hash chaining (`previous_hash` / `entry_hash`). | `backend/app/models/audit_log.py`, `backend/app/services/audit_service.py`, `backend/alembic/versions/e458ef347529_*.py` |

---

## 3. System Architecture & Database ERD

```mermaid
flowchart LR
    Browser["User Browser\nReact 19 + Vite + Tailwind\n(http://localhost:5173)"] -->|REST JSON / Multipart + Bearer JWT| API["FastAPI Backend\n(http://127.0.0.1:8000)"]
    API --> RL["Rate Limiter & JWT Auth\nArgon2id + PyJWT + Revocation"]
    API --> Val["File Validator\nMIME + Magic Bytes + Size"]
    API --> Crypto["AES-128-GCM + HKDF-SHA256\nVersioned DEK Wrapping"]
    API --> Audit["Append-Only Hash-Chained\nAudit Logger"]
    API -->|SQLAlchemy 2.0 + psycopg| PG[("PostgreSQL 17\ndocusafe_db")]
    Crypto -->|Encrypted <uuid>.enc| Disk[("storage/encrypted/")]
```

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

## 4. Detailed Workflows

### 4.1 Registration, Login & Logout Flow
1. **Registration (`POST /api/auth/register`):** Rate-limited per IP. Normalizes email (`strip().lower()`), enforces password policy (8–16 characters, 1 uppercase letter, 1 digit and 1 special character), hashes with Argon2id, persists `users` row, and logs `USER_REGISTERED`.
2. **Login (`POST /api/auth/login`):** Rate-limited per IP and per `(IP, email)` failed attempts (`HTTP 429` with `Retry-After` and generic message). Verifies Argon2id hash, rejects inactive accounts with generic `401`, resets `(IP, email)` failure bucket on success, issues 60-minute `HS256` JWT with unique `jti`, and logs `LOGIN_SUCCESS` / `LOGIN_FAILED`.
3. **Logout (`POST /api/auth/logout`):** Records token `jti` in `revoked_tokens` (so the token cannot be reused) and logs `LOGOUT_SUCCESS`.

### 4.2 Document Upload, Key Management & Reliability
1. **Validation First:** `validate_upload_file` checks filename safety, extension allow-list, non-empty size, `<= 10 MB`, MIME compatibility, and magic bytes/OOXML/UTF-8 content **before** touching disk or DB.
2. **Envelope Encryption:** Generates random 128-bit DEK and 12-byte nonce, encrypts plaintext with AES-128-GCM bound to `docusafe:doc:v{key_version}:owner:{owner_id}:file:{stored_filename}`, derives KEK for `active_master_key_version` via HKDF-SHA256, and wraps DEK.
3. **Atomic Storage & Cleanup:** `write_encrypted_bytes` writes to a temporary file and atomically renames to `<uuid>.enc`. If DB commit fails, `delete_encrypted_file` removes the `.enc` file.
4. **Master Key Rotation (`python -m app.cli.rotate_keys`):** Unwraps existing `wrapped_dek` with `kek_version` and rewraps under `target_version` without modifying `.enc` ciphertext files on disk (`key_version` remains unchanged for backward-compatible AAD verification).

### 4.3 Download & Safe Deletion Flow
- **Download (`GET /api/documents/{id}/download`):** Enforces `owner_id`, reads `.enc`, unwraps DEK using `document.kek_version`, verifies AES-GCM tag + AAD + SHA-256, logs `DOCUMENT_DOWNLOADED`, and streams bytes with `Cache-Control: no-store`. Missing files return `404`; missing key versions return `503`; tampering returns `422` + `TAMPER_DETECTED`.
- **Delete (`DELETE /api/documents/{id}`):** Enforces `owner_id`, stages `.enc` rename (`.deleting`), commits DB deletion + `DOCUMENT_DELETED` audit log, then unlinks staged file (restoring `.enc` if DB commit fails).

---

## 5. Frontend Design & UX

The React frontend (`frontend/src/`) uses a light, minimal cybersecurity SaaS layout (`#F7F9FC` background, `#FFFFFF` cards, `#172033` text, `#2563EB` primary accent, `#0F9D8A` security accent, `#E2E8F0` borders):
- **AuthView (`AuthView.jsx`):** Responsive two-column Sign In / Create Account screen with show/hide password toggles, confirm-password validation, inline alerts, and live backend/PostgreSQL status pill.
- **VaultDashboard (`VaultDashboard.jsx`):** Desktop sidebar + collapsible mobile menu (`Vault`, `AES Visualizer`, `Security Activity`, `Sign Out`), real summary cards (`Total Documents`, `Encrypted Documents`, `Recent Uploads (7d)`), drag-and-drop upload card with dynamic policy & upload progress bar, responsive document table, accessible delete confirmation modal (`ConfirmDialog.jsx`), and color-coded Security Activity table.
- **AES Visualizer** first prepares a sample file and expands the four initial words into K0 through K10 using RotWord, SubWord and Rcon. The plaintext stage unlocks after the key schedule. It shows up to 16 file bytes and the GCM counter block. AES applies an initial AddRoundKey, nine full rounds and a final round without MixColumns. The visualizer XORs the resulting keystream with the plaintext and checks the first ciphertext block against storage after saving.

---

## 6. API Endpoints Reference

| Method | Path | Auth | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | Public | Process health check |
| `GET` | `/health/database` | Public | PostgreSQL `SELECT 1` check |
| `POST` | `/api/auth/register` | Public (rate-limited) | Account registration |
| `POST` | `/api/auth/login` | Public (rate-limited) | Login & JWT issuance |
| `POST` | `/api/auth/logout` | Bearer JWT | Token `jti` revocation |
| `GET` | `/api/auth/me` | Bearer JWT | Current user profile |
| `GET` | `/api/documents/policy` | Bearer JWT | Upload size & allowed extensions |
| `POST` | `/api/documents` | Bearer JWT | Validate, encrypt, and store document |
| `POST` | `/api/documents/prepare-visualize` | Bearer JWT | Stage encrypted file in memory and return visualization data |
| `POST` | `/api/documents/commit-visualize/{preview_id}` | Bearer JWT | Save the staged file and return a ciphertext preview |
| `POST` | `/api/documents/encrypt-visualize` | Bearer JWT | Encrypt & store document + return AES-128-GCM Block 1 trace |
| `GET` | `/api/documents` | Bearer JWT | List owned documents |
| `GET` | `/api/documents/{id}` | Bearer JWT | Owned document metadata |
| `GET` | `/api/documents/{id}/ciphertext-preview` | Bearer JWT | Non-secret stored Block 0 & GCM tag hex preview |
| `GET` | `/api/documents/{id}/download` | Bearer JWT | Verify, decrypt, and download |
| `DELETE` | `/api/documents/{id}` | Bearer JWT | Safe metadata + file deletion |
| `GET` | `/api/audit-logs` | Bearer JWT | User's own security audit logs |

---

## 7. Verification, Testing & Known Limitations

- **Fast Automated Suite (`.\.venv\Scripts\pytest.exe -q -k "not postgres"`):** **26 passed, 1 deselected** (SQLite + temporary storage tests covering auth, rate limiting, JWT revocation, Argon2id, AES-128-GCM, key rotation, AES-128-GCM Block 1 tracer & visualizer endpoints, magic-byte/MIME validation, reliability cleanup, database storage mode, concurrent uploads, cross-user `403`, tamper `422`, and audit immutability/hash-chain verification).
- **PostgreSQL Integration Suite (`backend/tests/test_postgres_integration.py`):** Configured with a safety guard rejecting `docusafe_db` / `DATABASE_URL`; runs Alembic migrations, full API round-trip, and PostgreSQL `BEFORE UPDATE OR DELETE` audit-trigger enforcement when `TEST_DATABASE_URL` is set to a separate test DB.
- **Frontend Production Build (`npm.cmd run build`):** Built cleanly (`35 modules transformed`).
- **Alembic State (`alembic upgrade head`):** At revision `e458ef347529 (head)` on `docusafe_db` with existing user, documents, and audit records preserved.
- **Known Limitations / Manual Production Steps:**
  1. In-memory rate limiting is single-process; use reverse-proxy or shared store limits in multi-worker production.
  2. PostgreSQL audit triggers protect against application/SQL mutations, not a privileged database superuser/owner.
  3. Frontend uses `sessionStorage` for local HTTP development; production HTTPS deployments should use `HttpOnly; Secure; SameSite` cookies.
  4. Optional PostgreSQL integration tests require manually creating `docusafe_test_db` and setting `TEST_DATABASE_URL`.
