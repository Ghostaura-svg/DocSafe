"""File upload validation tests covering magic bytes, MIME checks, traversal, and size limits."""

from io import BytesIO
import zipfile

from fastapi.testclient import TestClient


def _auth_headers(client: TestClient) -> dict[str, str]:
    client.post(
        "/api/auth/register",
        json={
            "full_name": "File Validator",
            "email": "files@example.com",
            "password": "ValidPassword1!",
        },
    )
    login = client.post(
        "/api/auth/login",
        json={"email": "files@example.com", "password": "ValidPassword1!"},
    )
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def _build_minimal_docx() -> bytes:
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types></Types>")
        zf.writestr("word/document.xml", "<document/>")
    return buf.getvalue()


def test_valid_pdf_text_and_docx_uploads(client: TestClient) -> None:
    headers = _auth_headers(client)

    pdf_resp = client.post(
        "/api/documents",
        headers=headers,
        files={"file": ("report.pdf", b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n", "application/pdf")},
    )
    assert pdf_resp.status_code == 201

    txt_resp = client.post(
        "/api/documents",
        headers=headers,
        files={"file": ("notes.txt", b"Plain UTF-8 document text.\n", "text/plain")},
    )
    assert txt_resp.status_code == 201

    docx_resp = client.post(
        "/api/documents",
        headers=headers,
        files={
            "file": (
                "paper.docx",
                _build_minimal_docx(),
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            )
        },
    )
    assert docx_resp.status_code == 201


def test_rejects_mismatched_content_and_invalid_mime_types(client: TestClient) -> None:
    headers = _auth_headers(client)

    # Disallowed extension
    assert (
        client.post(
            "/api/documents",
            headers=headers,
            files={"file": ("payload.exe", b"MZ\x90\x00", "application/octet-stream")},
        ).status_code
        == 400
    )

    # Windows executable disguised as PDF
    assert (
        client.post(
            "/api/documents",
            headers=headers,
            files={"file": ("fake.pdf", b"MZ\x90\x00binary", "application/pdf")},
        ).status_code
        == 400
    )

    # Plain text disguised as PDF
    assert (
        client.post(
            "/api/documents",
            headers=headers,
            files={"file": ("not_a_pdf.pdf", b"Just plain text", "application/pdf")},
        ).status_code
        == 400
    )

    # Valid PDF bytes with invalid/mismatched MIME type
    assert (
        client.post(
            "/api/documents",
            headers=headers,
            files={"file": ("mismatch.pdf", b"%PDF-1.4\nbody", "image/png")},
        ).status_code
        == 400
    )

    # Malicious HTML MIME on .txt file
    assert (
        client.post(
            "/api/documents",
            headers=headers,
            files={"file": ("script.txt", b"<script>alert(1)</script>", "text/html")},
        ).status_code
        == 400
    )

    # Binary PE disguised as .txt
    assert (
        client.post(
            "/api/documents",
            headers=headers,
            files={"file": ("binary.txt", b"MZ\x90\x00\x03\x00\x00\x00", "text/plain")},
        ).status_code
        == 400
    )

    # Invalid JSON uploaded as .json
    assert (
        client.post(
            "/api/documents",
            headers=headers,
            files={"file": ("broken.json", b"{not valid json", "application/json")},
        ).status_code
        == 400
    )


def test_rejects_empty_oversized_malicious_and_traversal_filenames(client: TestClient) -> None:
    headers = _auth_headers(client)

    assert (
        client.post(
            "/api/documents",
            headers=headers,
            files={"file": ("empty.txt", b"", "text/plain")},
        ).status_code
        == 400
    )

    assert (
        client.post(
            "/api/documents",
            headers=headers,
            files={"file": ("huge.txt", b"a" * (1024 * 1024 + 5), "text/plain")},
        ).status_code
        == 413
    )

    # Path traversal rejected
    assert (
        client.post(
            "/api/documents",
            headers=headers,
            files={"file": ("../../etc/passwd.txt", b"safe text", "text/plain")},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/documents",
            headers=headers,
            files={"file": ("..\\..\\windows.txt", b"safe text", "text/plain")},
        ).status_code
        == 400
    )

    # Hidden/control-char malicious filename rejected
    assert (
        client.post(
            "/api/documents",
            headers=headers,
            files={"file": (".htaccess.txt", b"safe text", "text/plain")},
        ).status_code
        == 400
    )
