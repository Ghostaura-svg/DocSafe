"""Integration tests for registration, login, rate limiting, JWT revocation, and health."""

from datetime import timedelta

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.audit_log import AuditLog
from app.models.user import User
from app.security.jwt import create_access_token
from app.security.rate_limit import auth_rate_limiter


def test_health_endpoints(client: TestClient) -> None:
    health_resp = client.get("/health")
    assert health_resp.status_code == 200
    assert health_resp.json() == {"status": "running"}

    db_resp = client.get("/health/database")
    assert db_resp.status_code == 200
    assert db_resp.json() == {"status": "ok", "database": "connected"}


def test_registration_stores_argon2id_hash_and_rejects_duplicates(
    client: TestClient, db_session: Session
) -> None:
    resp = client.post(
        "/api/auth/register",
        json={
            "full_name": "Alice Security",
            "email": "  Alice@Example.COM ",
            "password": "StrongPassword1",
        },
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["email"] == "alice@example.com"
    assert body["full_name"] == "Alice Security"
    assert "password" not in body
    assert "password_hash" not in body

    user_in_db = db_session.scalar(select(User).where(User.email == "alice@example.com"))
    assert user_in_db is not None
    assert user_in_db.password_hash.startswith("$argon2id$")
    assert user_in_db.password_hash != "StrongPassword1"

    dup_resp = client.post(
        "/api/auth/register",
        json={
            "full_name": "Alice Again",
            "email": "alice@example.com",
            "password": "AnotherPassword2",
        },
    )
    assert dup_resp.status_code == 409


def test_login_jwt_logout_revocation_and_invalid_credentials(
    client: TestClient, db_session: Session
) -> None:
    client.post(
        "/api/auth/register",
        json={
            "full_name": "Bob Vault",
            "email": "bob@example.com",
            "password": "VaultPassword9",
        },
    )

    bad_login = client.post(
        "/api/auth/login",
        json={"email": "bob@example.com", "password": "WrongPassword9"},
    )
    assert bad_login.status_code == 401

    failed_audit = db_session.scalar(
        select(AuditLog).where(AuditLog.event_type == "LOGIN_FAILED")
    )
    assert failed_audit is not None
    assert failed_audit.outcome == "FAILURE"
    assert "WrongPassword9" not in (failed_audit.details or "")

    good_login = client.post(
        "/api/auth/login",
        json={"email": "bob@example.com", "password": "VaultPassword9"},
    )
    assert good_login.status_code == 200
    token_data = good_login.json()
    assert token_data["token_type"] == "bearer"
    token = token_data["access_token"]

    me_resp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_resp.status_code == 200
    assert me_resp.json()["email"] == "bob@example.com"

    # Reject missing, malformed, and expired tokens.
    assert client.get("/api/auth/me").status_code == 401
    assert (
        client.get("/api/auth/me", headers={"Authorization": "Bearer not.a.jwt"}).status_code
        == 401
    )

    expired_token, _ = create_access_token(
        user_id=token_data["user"]["id"],
        email="bob@example.com",
        expires_delta=timedelta(seconds=-10),
    )
    assert (
        client.get(
            "/api/auth/me", headers={"Authorization": f"Bearer {expired_token}"}
        ).status_code
        == 401
    )

    # Logout revokes the token jti so reuse is rejected.
    logout_resp = client.post("/api/auth/logout", headers={"Authorization": f"Bearer {token}"})
    assert logout_resp.status_code == 204
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_inactive_user_rejected(client: TestClient, db_session: Session) -> None:
    reg = client.post(
        "/api/auth/register",
        json={
            "full_name": "Inactive User",
            "email": "inactive@example.com",
            "password": "ValidPassword1",
        },
    )
    assert reg.status_code == 201
    login = client.post(
        "/api/auth/login",
        json={"email": "inactive@example.com", "password": "ValidPassword1"},
    )
    token = login.json()["access_token"]

    user = db_session.scalar(select(User).where(User.email == "inactive@example.com"))
    assert user is not None
    user.is_active = False
    db_session.commit()

    assert (
        client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code
        == 401
    )
    assert (
        client.post(
            "/api/auth/login",
            json={"email": "inactive@example.com", "password": "ValidPassword1"},
        ).status_code
        == 401
    )


def test_login_rate_limiting_and_window_expiry(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    current_time = [1000.0]
    monkeypatch.setattr(auth_rate_limiter, "_time_fn", lambda: current_time[0])
    monkeypatch.setattr(settings, "login_account_rate_limit", 3)
    monkeypatch.setattr(settings, "login_ip_rate_limit", 10)
    monkeypatch.setattr(settings, "auth_rate_limit_window_seconds", 60)

    client.post(
        "/api/auth/register",
        json={
            "full_name": "Rate User",
            "email": "rate@example.com",
            "password": "ValidPassword1",
        },
    )

    # Normal login works
    ok_resp = client.post(
        "/api/auth/login",
        json={"email": "rate@example.com", "password": "ValidPassword1"},
    )
    assert ok_resp.status_code == 200

    # 3 failed attempts succeed with 401; 4th triggers 429 without revealing email existence
    for _ in range(3):
        fail_resp = client.post(
            "/api/auth/login",
            json={"email": "rate@example.com", "password": "WrongPassword1"},
        )
        assert fail_resp.status_code == 401

    limited_resp = client.post(
        "/api/auth/login",
        json={"email": "rate@example.com", "password": "ValidPassword1"},
    )
    assert limited_resp.status_code == 429
    assert "Retry-After" in limited_resp.headers
    assert "exists" not in limited_resp.json()["detail"].lower()

    # Unknown email also gets same generic 429 behavior after 3 failures
    for _ in range(3):
        assert (
            client.post(
                "/api/auth/login",
                json={"email": "nonexistent@example.com", "password": "WrongPassword1"},
            ).status_code
            == 401
        )
    assert (
        client.post(
            "/api/auth/login",
            json={"email": "nonexistent@example.com", "password": "WrongPassword1"},
        ).status_code
        == 429
    )

    # Once the rate-limit window expires, normal login works again
    current_time[0] += 61.0
    recovered_resp = client.post(
        "/api/auth/login",
        json={"email": "rate@example.com", "password": "ValidPassword1"},
    )
    assert recovered_resp.status_code == 200


def test_registration_rate_limiting(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "register_ip_rate_limit", 2)
    monkeypatch.setattr(settings, "auth_rate_limit_window_seconds", 60)

    for idx in range(2):
        resp = client.post(
            "/api/auth/register",
            json={
                "full_name": f"User {idx}",
                "email": f"reg{idx}@example.com",
                "password": "ValidPassword1",
            },
        )
        assert resp.status_code == 201

    blocked = client.post(
        "/api/auth/register",
        json={
            "full_name": "User Blocked",
            "email": "reg_blocked@example.com",
            "password": "ValidPassword1",
        },
    )
    assert blocked.status_code == 429
