# DocuSafe – Password-Protected Secure Document Vault

DocuSafe is an information-security web application for securely storing, managing, and retrieving personal documents. It combines **Argon2id** password hashing, rate-limited authentication, **JWT** bearer sessions with logout revocation, owner-enforced authorization, **AES-128-GCM** envelope encryption with versioned **HKDF-SHA256** DEK wrapping, tamper detection, and append-only hash-chained **audit logging**.

## Technology Stack

- **Frontend:** React 19, Vite 6, Tailwind CSS 3, JavaScript
- **Backend:** Python 3.10.11, FastAPI, Pydantic v2
- **Cryptography:** PyCA `cryptography` (AES-128-GCM, HKDF-SHA256), `argon2-cffi` (Argon2id), `PyJWT` (HS256), Python `hashlib` (SHA-256)
- **Database:** PostgreSQL 17, SQLAlchemy 2.0 (`>=2.0,<2.1`), `psycopg` 3, Alembic
- **Testing:** Pytest + HTTPX / FastAPI `TestClient`

## Repository Layout

```text
DocSafe/
├── backend/
│   ├── alembic/              # Alembic migration environment & revisions
│   ├── app/
│   │   ├── cli/              # Controlled maintenance commands (rotate_keys.py)
│   │   ├── core/             # Typed settings & versioned master key config
│   │   ├── database/         # SQLAlchemy Base, engine, and get_db dependency
│   │   ├── models/           # User, Document, AuditLog, RevokedToken ORM models
│   │   ├── routes/           # Auth, Documents, and Audit Log endpoints
│   │   ├── schemas/          # Pydantic request/response schemas
│   │   ├── security/         # Argon2id, JWT, AES-128-GCM, rate limiter, dependencies
│   │   ├── services/         # Auth, file validation/storage, document vault, audit, key rotation
│   │   └── main.py           # FastAPI entry point & health endpoints
│   ├── tests/                # SQLite unit/API tests & PostgreSQL integration tests
│   ├── .env.example          # Safe environment template (placeholders only)
│   └── requirements.txt
├── docs/
│   └── architecture_and_security.md
├── frontend/
│   ├── src/
│   │   ├── api/              # REST + XHR progress client & sessionStorage handling
│   │   ├── components/       # AuthView, VaultDashboard, ConfirmDialog, Icons
│   │   └── App.jsx
│   └── package.json
├── storage/encrypted/        # Server-side encrypted <uuid>.enc files (gitignored)
├── PROJECT_REPORT.md
└── DocuSafe_Project_Report.docx
```

## Setup & Startup Commands

### 1. Environment Configuration

Copy `backend/.env.example` to `backend/.env` (never commit `backend/.env` to Git):
- `DATABASE_URL` — PostgreSQL 17 connection string (`postgresql+psycopg://docusafe_user:...@localhost:5432/docusafe_db`)
- `JWT_SECRET_KEY` — long random signing secret
- `MASTER_ENCRYPTION_KEY` — URL-safe base64-encoded 32-byte HKDF master secret (version `1`)
- Optional for key rotation: `ACTIVE_MASTER_KEY_VERSION` and `MASTER_ENCRYPTION_KEYS` (`2:<base64_v2>,...`)

### 2. Backend (`backend/`)

```powershell
cd backend
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
alembic upgrade head
uvicorn app.main:app --reload
```

- API base URL: `http://127.0.0.1:8000`
- Swagger UI: `http://127.0.0.1:8000/docs`
- Health endpoints: `GET /health`, `GET /health/database`

### 3. Frontend (`frontend/`)

In a second terminal:

```powershell
cd frontend
npm.cmd install
npm.cmd run dev
```

- Frontend URL: `http://localhost:5173`
- Production build check: `npm.cmd run build`

## Automated Testing

### Fast SQLite Unit & API Test Suite

Uses an isolated in-memory SQLite database and temporary encrypted storage directory (safe — never touches `docusafe_db` or `storage/encrypted/`):

```powershell
cd backend
.\.venv\Scripts\pytest.exe -v
```

### Dedicated PostgreSQL Integration Tests

Create a separate PostgreSQL database (for example `docusafe_test_db`), set `TEST_DATABASE_URL` in your terminal (never point to `docusafe_db`), and run:

```powershell
cd backend
$env:TEST_DATABASE_URL="postgresql+psycopg://docusafe_user:YOUR_URL_ENCODED_PASSWORD@localhost:5432/docusafe_test_db"
.\.venv\Scripts\pytest.exe -m postgres -v
```

## Controlled Master Key Rotation

To rotate DEK wrapping keys without decrypting/re-encrypting `.enc` files on disk (keep `MASTER_ENCRYPTION_KEY` as v1 while old documents depend on it):

```powershell
cd backend
.\.venv\Scripts\python.exe -m app.cli.rotate_keys --target-version 2 --dry-run
.\.venv\Scripts\python.exe -m app.cli.rotate_keys --target-version 2
```

## API Endpoints

- `GET /health`, `GET /health/database` — API and PostgreSQL health checks
- `POST /api/auth/register` — Register account (rate-limited, Argon2id hash)
- `POST /api/auth/login` — Authenticate and receive JWT access token (rate-limited)
- `POST /api/auth/logout` — Revoke current JWT `jti` on the backend
- `GET /api/auth/me` — Get current authenticated user profile
- `GET /api/documents/policy` — Return active upload size and extension policy
- `POST /api/documents` — Validate signature/MIME/size, encrypt with AES-128-GCM, and store
- `POST /api/documents/prepare-visualize` — Stage an encrypted sample and return the AES-128 trace
- `POST /api/documents/commit-visualize/{preview_id}` — Save the staged file and return a ciphertext preview
- `POST /api/documents/encrypt-visualize` — Encrypt & store full file and return FIPS 197 Block 1 AES-128-GCM step trace
- `GET /api/documents` — List documents owned by the authenticated user
- `GET /api/documents/{id}` — Retrieve owned document metadata
- `GET /api/documents/{id}/ciphertext-preview` — Inspect stored first-block ciphertext & GCM tag hex
- `GET /api/documents/{id}/download` — Verify ownership & GCM integrity, decrypt, and download
- `DELETE /api/documents/{id}` — Safely delete owned document metadata and `.enc` file
- `GET /api/audit-logs` — View recent security audit events for the authenticated user

See [docs/architecture_and_security.md](docs/architecture_and_security.md) and [PROJECT_REPORT.md](PROJECT_REPORT.md) for architecture, key rotation, backup/recovery, and limitations.

## AES-128 visualization

New files use 16-byte document and wrapping keys. Keep the existing 32-byte HKDF master secret for access to older files. Existing files retain their original encryption when wrapping keys rotate.

The web visualizer requests prepare-visualize?block_demo=true. It uses a demonstration key and the first 16 file bytes, adding trailing zero bytes only to short examples. It shows the column-major state and ten AES rounds, then displays the block ciphertext in byte order. Save to vault stores the complete original using a separate AES-128-GCM key. The legacy GCM trace endpoints expose the traced key and should only be used with samples.

## Sign-in security

Run `alembic upgrade head` from the backend after installing the Python requirements. Sessions issued before the session-state migration require a new login.

- Set `LOGIN_LOCKOUT_SECONDS=30` in `backend/.env` and restart the API to change the lockout duration. `LOGIN_ACCOUNT_RATE_LIMIT` defaults to 5 consecutive failures. A successful sign-in clears the counter. The IP traffic limit remains independent.
- The API rejects sessions after 15 minutes without activity. Browser interaction reports keep active sessions current. The absolute token lifetime is still set by `ACCESS_TOKEN_EXPIRE_MINUTES`.
- New passwords and changes require 8–16 characters with at least one uppercase letter, one digit and one special character (punctuation or symbol). Existing passwords continue to work.
- Serve the site and API over HTTPS outside local development. The browser uses a bearer token in session storage. Sign out before leaving a shared browser.
