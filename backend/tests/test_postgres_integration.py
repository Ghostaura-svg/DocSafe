"""PostgreSQL integration tests against an explicit isolated TEST_DATABASE_URL.

Safety: Refuses to run if TEST_DATABASE_URL is unset or targets the development DB (`docusafe_db`).
"""

import os
from pathlib import Path
from urllib.parse import urlparse

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import BACKEND_DIR, settings
from app.database.session import get_db
from app.main import app as fastapi_app
from app.services.audit_service import verify_audit_chain


def _get_safe_test_postgres_url() -> str:
    test_url = os.getenv("TEST_DATABASE_URL", "").strip()
    if not test_url:
        pytest.skip("TEST_DATABASE_URL is not configured; skipping PostgreSQL integration tests.")

    parsed_test = urlparse(test_url)
    parsed_dev = urlparse(settings.database_url)
    test_db_name = parsed_test.path.lstrip("/")
    dev_db_name = parsed_dev.path.lstrip("/")

    if "postgresql" not in parsed_test.scheme:
        raise RuntimeError("TEST_DATABASE_URL must be a PostgreSQL URL.")
    if test_url == settings.database_url or test_db_name == dev_db_name or test_db_name == "docusafe_db":
        raise RuntimeError(
            "Safety block: TEST_DATABASE_URL must never point to the development database!"
        )
    return test_url


@pytest.mark.postgres
def test_postgres_migrations_end_to_end_and_audit_trigger(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    test_url = _get_safe_test_postgres_url()

    storage_dir = tmp_path / "pg_encrypted"
    storage_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(settings, "database_url", test_url)
    monkeypatch.setattr(settings, "encrypted_storage_dir", storage_dir)

    alembic_cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", test_url.replace("%", "%%"))
    command.upgrade(alembic_cfg, "head")

    pg_engine = create_engine(test_url, pool_pre_ping=True)
    PgSessionLocal = sessionmaker(
        bind=pg_engine,
        class_=Session,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )

    def override_get_db():
        db = PgSessionLocal()
        try:
            yield db
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    fastapi_app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(fastapi_app) as pg_client:
            assert pg_client.get("/health/database").status_code == 200
            reg = pg_client.post(
                "/api/auth/register",
                json={
                    "full_name": "PG Integration",
                    "email": "pgtest@example.com",
                    "password": "PgPassword123!",
                },
            )
            assert reg.status_code in {201, 409}
            login = pg_client.post(
                "/api/auth/login",
                json={"email": "pgtest@example.com", "password": "PgPassword123!"},
            )
            assert login.status_code == 200
            headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

            up = pg_client.post(
                "/api/documents",
                headers=headers,
                files={"file": ("pg_doc.txt", b"PostgreSQL roundtrip check", "text/plain")},
            )
            assert up.status_code == 201
            doc_id = up.json()["id"]

            dl = pg_client.get(f"/api/documents/{doc_id}/download", headers=headers)
            assert dl.status_code == 200
            assert dl.content == b"PostgreSQL roundtrip check"

            assert pg_client.delete(f"/api/documents/{doc_id}", headers=headers).status_code == 204

        # Verify PostgreSQL trigger blocks raw SQL UPDATE/DELETE on audit_logs
        with PgSessionLocal() as db:
            valid, _ = verify_audit_chain(db)
            assert valid is True
            with pytest.raises(DBAPIError):
                db.execute(text("UPDATE audit_logs SET details = 'forged' WHERE id = (SELECT max(id) FROM audit_logs)"))
                db.commit()
            db.rollback()
            with pytest.raises(DBAPIError):
                db.execute(text("DELETE FROM audit_logs WHERE id = (SELECT max(id) FROM audit_logs)"))
                db.commit()
            db.rollback()
    finally:
        fastapi_app.dependency_overrides.clear()
        pg_engine.dispose()
