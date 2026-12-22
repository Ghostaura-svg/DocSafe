"""Pytest fixtures providing isolated database, rate-limiter reset, and encrypted storage."""

import base64
from collections.abc import Generator
import os
from pathlib import Path

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

# Set isolated test secrets before importing application settings/modules.
os.environ.setdefault("JWT_SECRET_KEY", "test-jwt-secret-key-at-least-32-chars-long")
os.environ.setdefault(
    "MASTER_ENCRYPTION_KEY",
    base64.urlsafe_b64encode(b"0123456789abcdef0123456789abcdef").decode("ascii"),
)
os.environ.setdefault("MAX_UPLOAD_SIZE_BYTES", "1048576")

from app import models  # noqa: F401  Ensure all models register with Base.metadata
from app.core.config import settings
from app.database.base import Base
from app.database.session import get_db
from app.main import app as fastapi_app
from app.security.rate_limit import auth_rate_limiter


@pytest.fixture(autouse=True)
def reset_rate_limiter() -> Generator[None, None, None]:
    """Ensure every test starts with a clean in-memory auth rate-limiter state."""
    auth_rate_limiter.clear()
    yield
    auth_rate_limiter.clear()


@pytest.fixture()
def db_session(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Generator[Session, None, None]:
    """Create an isolated SQLite database and temporary encrypted storage directory."""
    storage_dir = tmp_path / "encrypted"
    storage_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(settings, "encrypted_storage_dir", storage_dir)
    monkeypatch.setattr(settings, "storage_backend", "local")
    monkeypatch.setattr(settings, "max_upload_size_bytes", 1024 * 1024)
    monkeypatch.setattr(
        settings,
        "jwt_secret_key",
        "test-jwt-secret-key-at-least-32-chars-long",
    )
    monkeypatch.setattr(
        settings,
        "master_encryption_key",
        base64.urlsafe_b64encode(b"0123456789abcdef0123456789abcdef").decode("ascii"),
    )
    monkeypatch.setattr(settings, "master_encryption_keys", "")
    monkeypatch.setattr(settings, "active_master_key_version", 1)
    monkeypatch.setattr(settings, "auth_rate_limit_window_seconds", 60)
    monkeypatch.setattr(settings, "login_ip_rate_limit", 15)
    monkeypatch.setattr(settings, "login_account_rate_limit", 5)
    monkeypatch.setattr(settings, "register_ip_rate_limit", 5)

    engine = create_engine(
        f"sqlite+pysqlite:///{(tmp_path / 'vault.db').as_posix()}",
        connect_args={"check_same_thread": False},
    )
    TestingSessionLocal = sessionmaker(
        bind=engine,
        class_=Session,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    Base.metadata.create_all(bind=engine)

    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture()
def client(db_session: Session) -> Generator[TestClient, None, None]:
    """FastAPI TestClient wired to the isolated test database session."""

    def override_get_db() -> Generator[Session, None, None]:
        try:
            yield db_session
        except Exception:
            db_session.rollback()
            raise

    fastapi_app.dependency_overrides[get_db] = override_get_db
    with TestClient(fastapi_app) as test_client:
        yield test_client
    fastapi_app.dependency_overrides.clear()


@pytest.fixture()
def concurrent_client(db_session):
    # Match production's request-scoped transactions when the same client is used in threads.
    def isolated_session():
        with Session(db_session.get_bind(), autoflush=False, expire_on_commit=False) as session:
            yield session

    fastapi_app.dependency_overrides[get_db] = isolated_session
    try:
        with TestClient(fastapi_app) as test_client:
            yield test_client
    finally:
        fastapi_app.dependency_overrides.clear()
