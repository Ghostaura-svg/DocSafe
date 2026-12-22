"""Integration & security tests for document lifecycle, reliability, authorization, and audit protection."""

from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.audit_log import AuditLog, AuditLogImmutabilityError
from app.models.document import Document
from app.services import document_service, storage_service
from app.services.audit_service import verify_audit_chain


def _register_and_login(client: TestClient, full_name: str, email: str, password: str) -> str:
    reg = client.post(
        "/api/auth/register",
        json={"full_name": full_name, "email": email, "password": password},
    )
    assert reg.status_code == 201
    login = client.post("/api/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200
    return login.json()["access_token"]


def test_encrypted_upload_download_delete_and_storage_confidentiality(
    client: TestClient, db_session: Session
) -> None:
    token = _register_and_login(client, "Owner One", "owner@example.com", "OwnerPass123!")
    headers = {"Authorization": f"Bearer {token}"}
    plaintext = b"Confidential DocuSafe contract payload 2026."

    # Unauthenticated upload must fail.
    assert (
        client.post(
            "/api/documents",
            files={"file": ("secret.txt", plaintext, "text/plain")},
        ).status_code
        == 401
    )

    upload_resp = client.post(
        "/api/documents",
        headers=headers,
        files={"file": ("secret_contract.txt", plaintext, "text/plain")},
    )
    assert upload_resp.status_code == 201
    meta = upload_resp.json()
    assert meta["original_filename"] == "secret_contract.txt"
    assert meta["file_size"] == len(plaintext)
    assert meta["encryption_algorithm"] == "AES-128-GCM"
    assert "stored_filename" not in meta
    assert "wrapped_dek" not in meta
    assert "nonce" not in meta

    doc_row = db_session.get(Document, meta["id"])
    assert doc_row is not None
    encrypted_path = settings.encrypted_storage_dir / doc_row.stored_filename
    assert encrypted_path.exists()
    on_disk = encrypted_path.read_bytes()
    assert on_disk != plaintext
    assert b"Confidential DocuSafe" not in on_disk

    policy_resp = client.get("/api/documents/policy", headers=headers)
    assert policy_resp.status_code == 200
    assert ".pdf" in policy_resp.json()["allowed_extensions"]

    list_resp = client.get("/api/documents", headers=headers)
    assert list_resp.status_code == 200
    assert list_resp.json()["total"] == 1

    download_resp = client.get(f"/api/documents/{meta['id']}/download", headers=headers)
    assert download_resp.status_code == 200
    assert download_resp.content == plaintext

    del_resp = client.delete(f"/api/documents/{meta['id']}", headers=headers)
    assert del_resp.status_code == 204
    assert not encrypted_path.exists()
    assert client.get(f"/api/documents/{meta['id']}/download", headers=headers).status_code == 404

    # Historical audit events remain intact even after document deletion.
    audit_resp = client.get("/api/audit-logs", headers=headers)
    events = [item["event_type"] for item in audit_resp.json()["items"]]
    assert "DOCUMENT_UPLOADED" in events
    assert "DOCUMENT_DOWNLOADED" in events
    assert "DOCUMENT_DELETED" in events


def test_cross_user_authorization_and_audit_isolation(
    client: TestClient, db_session: Session
) -> None:
    token_a = _register_and_login(client, "User Alpha", "alpha@example.com", "AlphaPass123!")
    token_b = _register_and_login(client, "User Beta", "beta@example.com", "BetaPass123!")

    upload = client.post(
        "/api/documents",
        headers={"Authorization": f"Bearer {token_a}"},
        files={"file": ("alpha_note.txt", b"Alpha private note", "text/plain")},
    )
    assert upload.status_code == 201
    doc_id = upload.json()["id"]

    # User B cannot see User A's document in list, detail, download, or delete.
    b_headers = {"Authorization": f"Bearer {token_b}"}
    assert client.get("/api/documents", headers=b_headers).json()["total"] == 0
    assert client.get(f"/api/documents/{doc_id}", headers=b_headers).status_code == 403
    assert client.get(f"/api/documents/{doc_id}/download", headers=b_headers).status_code == 403
    assert client.delete(f"/api/documents/{doc_id}", headers=b_headers).status_code == 403

    # User B only sees User B's audit logs, never User A's DOCUMENT_UPLOADED.
    b_events = [item["event_type"] for item in client.get("/api/audit-logs", headers=b_headers).json()["items"]]
    assert "DOCUMENT_UPLOADED" not in b_events
    assert b_events.count("ACCESS_DENIED") == 3

    denied_logs = list(
        db_session.scalars(select(AuditLog).where(AuditLog.event_type == "ACCESS_DENIED")).all()
    )
    assert len(denied_logs) == 3


def test_ciphertext_tampering_and_missing_file_reliability(
    client: TestClient, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _register_and_login(client, "Tamper Test", "tamper@example.com", "TamperPass123!")
    headers = {"Authorization": f"Bearer {token}"}

    upload = client.post(
        "/api/documents",
        headers=headers,
        files={"file": ("integrity.txt", b"Original untampered content", "text/plain")},
    )
    doc_id = upload.json()["id"]
    doc_row = db_session.get(Document, doc_id)
    assert doc_row is not None

    encrypted_path = settings.encrypted_storage_dir / doc_row.stored_filename
    original_bytes = encrypted_path.read_bytes()

    # Tampered ciphertext -> 422 + TAMPER_DETECTED
    corrupted = bytearray(original_bytes)
    corrupted[-1] ^= 0x01
    encrypted_path.write_bytes(bytes(corrupted))
    assert client.get(f"/api/documents/{doc_id}/download", headers=headers).status_code == 422

    tamper_log = db_session.scalar(
        select(AuditLog).where(AuditLog.event_type == "TAMPER_DETECTED")
    )
    assert tamper_log is not None
    assert tamper_log.outcome == "FAILURE"

    # Missing key version -> 503 safely
    with monkeypatch.context() as mp:
        mp.setattr(doc_row, "kek_version", 99)
        db_session.flush()
        assert client.get(f"/api/documents/{doc_id}/download", headers=headers).status_code == 503

    # Missing file on disk -> 404 + DOCUMENT_DOWNLOAD_FAILED
    encrypted_path.unlink()
    assert client.get(f"/api/documents/{doc_id}/download", headers=headers).status_code == 404
    fail_log = db_session.scalar(
        select(AuditLog).where(AuditLog.event_type == "DOCUMENT_DOWNLOAD_FAILED")
    )
    assert fail_log is not None


def test_upload_and_delete_failure_cleanup_reliability(
    client: TestClient, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _register_and_login(client, "Rel Test", "reliable@example.com", "RelPass123!")
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Simulate filesystem write failure during upload -> no DB record created.
    def failing_write(*args, **kwargs):
        raise OSError("Simulated disk write failure")

    with monkeypatch.context() as mp:
        mp.setattr(document_service, "write_encrypted_bytes", failing_write)
        with pytest.raises(OSError):
            client.post(
                "/api/documents",
                headers=headers,
                files={"file": ("fs_fail.txt", b"Some text", "text/plain")},
            )
    assert db_session.scalars(select(Document)).all() == []

    # 2. Simulate DB commit failure after encrypted write -> newly written .enc file cleaned up.
    commit = db_session.commit
    def failing_commit():
        if db_session.new or db_session.deleted:
            raise RuntimeError("Simulated DB commit failure")
        commit()

    with monkeypatch.context() as mp:
        mp.setattr(db_session, "commit", failing_commit)
        with pytest.raises(RuntimeError):
            client.post(
                "/api/documents",
                headers=headers,
                files={"file": ("db_fail.txt", b"Some text", "text/plain")},
            )
    enc_files = list(settings.encrypted_storage_dir.glob("*.enc"))
    assert enc_files == []

    # 3. Normal upload succeeds, then simulate DB commit failure on delete -> staged .enc restored!
    ok_upload = client.post(
        "/api/documents",
        headers=headers,
        files={"file": ("keep_on_fail.txt", b"Safe content", "text/plain")},
    )
    assert ok_upload.status_code == 201
    doc_id = ok_upload.json()["id"]
    doc_row = db_session.get(Document, doc_id)
    assert doc_row is not None
    enc_path = settings.encrypted_storage_dir / doc_row.stored_filename
    assert enc_path.exists()

    with monkeypatch.context() as mp:
        mp.setattr(db_session, "commit", failing_commit)
        with pytest.raises(RuntimeError):
            client.delete(f"/api/documents/{doc_id}", headers=headers)

    # Original file restored cleanly after rollback
    assert enc_path.exists()
    assert list(settings.encrypted_storage_dir.glob("*.deleting")) == []


def test_audit_log_immutability_and_hash_chain_verification(
    client: TestClient, db_session: Session
) -> None:
    token = _register_and_login(client, "Audit Owner", "audit@example.com", "AuditPass123!")
    headers = {"Authorization": f"Bearer {token}"}
    client.post(
        "/api/documents",
        headers=headers,
        files={"file": ("audittest.txt", b"Audit body", "text/plain")},
    )

    valid, checked = verify_audit_chain(db_session)
    assert valid is True
    assert checked >= 3

    entry = db_session.scalars(select(AuditLog)).first()
    assert entry is not None

    # Application-level modification rejected
    entry.details = "Tampered detail"
    with pytest.raises(AuditLogImmutabilityError):
        db_session.flush()
    db_session.rollback()

    # Application-level deletion rejected
    entry_fresh = db_session.scalars(select(AuditLog)).first()
    db_session.delete(entry_fresh)
    with pytest.raises(AuditLogImmutabilityError):
        db_session.flush()
    db_session.rollback()


def test_concurrent_uploads_produce_distinct_encrypted_files(concurrent_client: TestClient) -> None:
    client = concurrent_client
    token = _register_and_login(client, "Concurrent User", "conc@example.com", "ConcPass123!")
    headers = {"Authorization": f"Bearer {token}"}

    def do_upload(idx: int) -> int:
        resp = client.post(
            "/api/documents",
            headers=headers,
            files={"file": (f"doc_{idx}.txt", f"Payload #{idx}".encode("utf-8"), "text/plain")},
        )
        return resp.status_code

    with ThreadPoolExecutor(max_workers=4) as pool:
        statuses = list(pool.map(do_upload, range(5)))

    assert all(code == 201 for code in statuses)
    list_resp = client.get("/api/documents", headers=headers)
    assert list_resp.status_code == 200
    assert list_resp.json()["total"] == 5


def test_database_storage_backend_roundtrip_tamper_and_local_fallback(
    client: TestClient, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _register_and_login(client, "Cloud User", "cloud@example.com", "CloudPass123!")
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Upload one document in local mode first (simulating legacy/local file)
    local_up = client.post(
        "/api/documents",
        headers=headers,
        files={"file": ("legacy_local.txt", b"Local disk payload", "text/plain")},
    )
    assert local_up.status_code == 201
    local_id = local_up.json()["id"]

    # 2. Switch to database storage backend (stateless server mode)
    monkeypatch.setattr(settings, "storage_backend", "database")

    # Legacy local document remains downloadable even after switching to database mode
    legacy_dl = client.get(f"/api/documents/{local_id}/download", headers=headers)
    assert legacy_dl.status_code == 200
    assert legacy_dl.content == b"Local disk payload"

    # New upload writes encrypted bytes to PostgreSQL BYTEA, not local disk
    db_up = client.post(
        "/api/documents",
        headers=headers,
        files={"file": ("cloud_doc.txt", b"Cloud database ciphertext payload", "text/plain")},
    )
    assert db_up.status_code == 201
    db_doc_id = db_up.json()["id"]
    db_doc = db_session.get(Document, db_doc_id)
    assert db_doc is not None
    assert db_doc.encrypted_data is not None
    assert b"Cloud database ciphertext" not in db_doc.encrypted_data
    assert not (settings.encrypted_storage_dir / db_doc.stored_filename).exists()

    # Authorized download decrypts exact bytes from database
    db_dl = client.get(f"/api/documents/{db_doc_id}/download", headers=headers)
    assert db_dl.status_code == 200
    assert db_dl.content == b"Cloud database ciphertext payload"

    # Tampering with database encrypted_data is caught (422)
    tampered = bytearray(db_doc.encrypted_data)
    tampered[0] ^= 0xFF
    db_doc.encrypted_data = bytes(tampered)
    db_session.commit()
    assert client.get(f"/api/documents/{db_doc_id}/download", headers=headers).status_code == 422

    # Clean delete works in database storage mode
    assert client.delete(f"/api/documents/{db_doc_id}", headers=headers).status_code == 204
    assert client.get(f"/api/documents/{db_doc_id}/download", headers=headers).status_code == 404
