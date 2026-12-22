from sqlalchemy import select

from app.core.config import settings
from app.models import ActiveSession, Document, User
from app.services import account_service
from app.services.audit_service import verify_audit_chain
from app.services.storage_service import resolve_safe_storage_path

PASSWORD = "Orchids-712!"


def register(client, email):
    creds = {"email": email, "password": PASSWORD}
    created = client.post("/api/auth/register", json={**creds, "full_name": "Test User"})
    assert created.status_code == 201
    return created.json()["id"], login(client, email)


def login(client, email):
    result = client.post("/api/auth/login", json={"email": email, "password": PASSWORD})
    return {"Authorization": "Bearer " + result.json()["access_token"]}


def upload(client, headers):
    result = client.post("/api/documents", headers=headers,
                         files={"file": ("sample.txt", b"example", "text/plain")})
    assert result.status_code == 201
    return result.json()["id"]


def remove(client, headers, password=PASSWORD):
    return client.request("DELETE", "/api/auth/me", headers=headers, json={"current_password": password})


def test_delete_scope_and_reuse(client, db_session, monkeypatch):
    email = "first@example.com"
    _, other = register(client, "second@example.com")
    other_doc = upload(client, other)
    uid, headers = register(client, email)
    second = login(client, email)
    doc = upload(client, headers)
    path = resolve_safe_storage_path(db_session.get(Document, doc).stored_filename)
    monkeypatch.setattr(settings, "storage_backend", "database")
    upload(client, headers)
    assert remove(client, {}).status_code == 401
    assert remove(client, headers, "incorrect").status_code == 400
    assert client.request("DELETE", "/api/auth/me", headers=headers,
                          json={"current_password": PASSWORD, "user_id": 1}).status_code == 422
    assert path.exists()
    assert remove(client, headers).status_code == 204
    assert not path.exists()
    assert db_session.get(User, uid) is None
    assert db_session.scalar(select(Document).where(Document.owner_id == uid)) is None
    assert db_session.scalar(select(ActiveSession).where(ActiveSession.user_id == uid)) is None
    for h in [headers, second]:
        assert client.get("/api/documents", headers=h).status_code == 401
    assert client.get(f"/api/documents/{other_doc}/download", headers=other).content == b"example"
    assert client.post("/api/auth/login", json={"email": email, "password": PASSWORD}).status_code == 401
    new_id, fresh = register(client, email)
    assert new_id != uid
    assert client.get("/api/documents", headers=fresh).json()["total"] == 0
    assert verify_audit_chain(db_session)[0]


def test_partial_staging_failure_restores_files(client, monkeypatch, db_session):
    _, h = register(client, "safe@example.com")
    docs = [upload(client, h), upload(client, h)]
    paths = [resolve_safe_storage_path(db_session.get(Document, i).stored_filename) for i in docs]
    original = account_service.stage_delete_encrypted_file
    def fail_second(name):
        if any(not p.exists() for p in paths):
            raise OSError("staging failure")
        return original(name)
    monkeypatch.setattr(account_service, "stage_delete_encrypted_file", fail_second)
    assert remove(client, h).status_code == 500
    assert all(p.exists() for p in paths)
    assert client.get("/api/documents", headers=h).json()["total"] == 2
