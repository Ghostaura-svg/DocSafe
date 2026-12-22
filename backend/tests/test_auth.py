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
            "password": "StrongPassword1!",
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
    assert user_in_db.password_hash != "StrongPassword1!"

    dup_resp = client.post(
        "/api/auth/register",
        json={
            "full_name": "Alice Again",
            "email": "alice@example.com",
            "password": "OtherPassword2!",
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
            "password": "VaultPassword9!",
        },
    )

    bad_login = client.post(
        "/api/auth/login",
        json={"email": "bob@example.com", "password": "WrongPassword9!"},
    )
    assert bad_login.status_code == 401

    failed_audit = db_session.scalar(
        select(AuditLog).where(AuditLog.event_type == "LOGIN_FAILED")
    )
    assert failed_audit is not None
    assert failed_audit.outcome == "FAILURE"
    assert "WrongPassword9!" not in (failed_audit.details or "")

    good_login = client.post(
        "/api/auth/login",
        json={"email": "bob@example.com", "password": "VaultPassword9!"},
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
            "password": "ValidPassword1!",
        },
    )
    assert reg.status_code == 201
    login = client.post(
        "/api/auth/login",
        json={"email": "inactive@example.com", "password": "ValidPassword1!"},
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
            json={"email": "inactive@example.com", "password": "ValidPassword1!"},
        ).status_code
        == 401
    )


def test_login_rate_limiting_and_window_expiry(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.security import session_state
    clock = [1000.0]
    monkeypatch.setattr(session_state, "time", lambda: clock[0])
    monkeypatch.setattr(settings, "login_lockout_seconds", 30)
    credentials = {"email": "rate@example.com", "password": "Orchid!82"}
    assert client.post("/api/auth/register", json={**credentials, "full_name": "Rate User"}).status_code == 201
    def login(email, password="wrong"):
        return client.post("/api/auth/login", json={"email": email, "password": password})

    for address in ("rate@example.com", "unknown@example.com"):
        for _ in range(4):
            assert login(address).status_code == 401
        locked = login(address.upper())
        assert locked.status_code == 429
        assert locked.headers["retry-after"] == "30"
    other = {**credentials, "email": "other@example.com"}
    assert client.post("/api/auth/register", json={**other, "full_name": "Other User"}).status_code == 201
    assert client.post("/api/auth/login", json=other).status_code == 200
    clock[0] += 29
    assert login(**credentials).status_code == 429
    clock[0] += 1
    assert login(**credentials).status_code == 200
    assert login(credentials["email"]).status_code == 401


def test_login_success_resets_failure_count(client):
    a = {"email": "reset@example.com", "password": "Walnut.lamp85"}
    assert client.post("/api/auth/register", json={**a, "full_name": "Example User"}).status_code == 201
    for _ in range(2):
        for _ in range(4):
            assert client.post("/api/auth/login", json={**a, "password": "wrong"}).status_code == 401
        assert client.post("/api/auth/login", json=a).status_code == 200


def test_idle_timeout_and_private_endpoints(client, monkeypatch):
    from app.security import session_state
    clock = [1000.0]
    monkeypatch.setattr(session_state, "time", lambda: clock[0])
    creds = {"email": "idle@example.com", "password": "Walnut+coffee!76"}
    client.post("/api/auth/register", json={**creds, "full_name": "Idle User"})
    def auth():
        token = client.post("/api/auth/login", json=creds).json()["access_token"]
        return {"Authorization": "Bearer " + token}
    first, second = auth(), auth()
    clock[0] += 899
    assert client.get("/api/auth/me", headers=first).status_code == 200
    clock[0] += 1
    assert client.get("/api/documents", headers=second).status_code == 401
    assert client.get("/api/documents", headers=first).status_code == 200
    clock[0] += 900
    for path in ["/api/documents", "/api/auth/me", "/api/documents/policy"]:
        for headers in [first, {}, {"Authorization": "Bearer fake"}]:
            assert client.get(path, headers=headers).status_code == 401


def test_weak_or_script_like_password_handling(client):
    info = {"email": "values@example.com", "full_name": "Example User"}
    for weak in ["abc123", "a"*24, "passwordpasswordpassword"]:
        rejected = client.post("/api/auth/register", json={**info, "password": weak})
        assert rejected.status_code == 422
        assert weak not in rejected.text
    literal = "<script>A1!</s>"
    registered = client.post("/api/auth/register", json={**info, "password": literal})
    assert registered.status_code == 201 and literal not in registered.text
    login = client.post("/api/auth/login", json={"email": info["email"], "password": literal})
    assert login.status_code == 200 and literal not in login.text
    assert login.headers["cache-control"] == "no-store"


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
                "password": "ValidPassword1!",
            },
        )
        assert resp.status_code == 201

    blocked = client.post(
        "/api/auth/register",
        json={
            "full_name": "User Blocked",
            "email": "reg_blocked@example.com",
            "password": "ValidPassword1!",
        },
    )
    assert blocked.status_code == 429


def test_password_change_and_session_rotation(client):
    login = {"email": "rotate@example.com", "password": "Original123!"}
    client.post("/api/auth/register", json={**login, "full_name": "Test User"})
    def headers(response):
        return {"Authorization": "Bearer " + response.json()["access_token"]}
    old = headers(client.post("/api/auth/login", json=login))
    other = headers(client.post("/api/auth/login", json=login))
    def change(current, new):
        return client.post("/api/auth/password", headers=old, json={
            "current_password": current, "new_password": new,
        })
    assert change("Invalid123", "Replacement456!").status_code == 400
    assert change("Original123!", "Original123!").status_code == 400
    assert change("Original123!", "weak").status_code == 422
    new = headers(change("Original123!", "Replacement456!"))
    for token in [old, other]:
        assert client.get("/api/auth/me", headers=token).status_code == 401
    assert client.get("/api/auth/me", headers=new).status_code == 200
    assert client.post("/api/auth/login", json=login).status_code == 401
    login["password"] = "Replacement456!"
    assert client.post("/api/auth/login", json=login).status_code == 200


@pytest.mark.parametrize("candidate", [
    "Abcde1!", "Abcdefghijklmn12!", "abcdef1!", "Abcdefg!", "Abcdefg1", "Abcdef1 ",
])
def test_new_password_policy_rejects_invalid_values(client, candidate):
    account = {"full_name": "Policy User", "email": "policy@example.com"}
    result = client.post("/api/auth/register", json={**account, "password": candidate})
    assert result.status_code == 422
    assert candidate not in result.text


def test_password_boundaries_and_legacy_sign_in(client, db_session):
    from app.security.passwords import hash_password

    email = "boundary@example.com"
    legacy = "Existing long phrase from previous policy"
    db_session.add(User(email=email, full_name="Existing", password_hash=hash_password(legacy)))
    db_session.commit()
    for current, new in [(legacy, "ABCDEF1!"), ("ABCDEF1!", "Abcdefghijklmn1!")]:
        login = client.post("/api/auth/login", json={"email": email, "password": current})
        headers = {"Authorization": "Bearer " + login.json()["access_token"]}
        def change(password):
            return client.post("/api/auth/password", headers=headers, json={
                "current_password": current, "new_password": password,
            })
        assert change("abcdef1!").status_code == 422
        assert change("Abcdefghijklmn12!").status_code == 422
        assert change(new).status_code == 200
    assert client.post("/api/auth/login", json={"email": email, "password": new}).status_code == 200
