"""Automated tests for FIPS 197 AES-128-GCM step tracer and visualizer endpoints."""

import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from app.security.aes_tracer import _expand_key_128, build_aes_128_gcm_trace, build_block_demo


def _register_and_login(client: TestClient, email: str, password: str) -> str:
    reg = client.post(
        "/api/auth/register",
        json={"full_name": "AES Tester", "email": email, "password": password},
    )
    assert reg.status_code == 201
    login = client.post("/api/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200
    return login.json()["access_token"]


def test_aes_tracer_matches_pyca_aesgcm_for_short_exact_and_multiblock() -> None:
    for sample in (b"Hi!", b"Exactly16Bytes!!", b"Hello DocuSafe AES-128-GCM Multi-Block File!"):
        dek = os.urandom(16)
        nonce = os.urandom(12)
        actual_ct = AESGCM(dek).encrypt(nonce, sample, b"aad")
        trace = build_aes_128_gcm_trace(
            plaintext=sample,
            dek=dek,
            nonce=nonce,
            actual_ciphertext=actual_ct,
        )
        assert trace["block_size_bits"] == 128
        assert trace["key_size_bits"] == 128
        assert trace["total_rounds"] == 10
        assert len(trace["key_schedule"]["round_keys"]) == 11
        assert [r["round"] for r in trace["rounds"]] == list(range(11))
        for rnd in trace["rounds"][1:10]:
            assert [s["operation"] for s in rnd["steps"]] == [
                "SubBytes", "ShiftRows", "MixColumns", "AddRoundKey",
            ]
        # Round 10 omits MixColumns
        assert [s["operation"] for s in trace["rounds"][-1]["steps"]] == [
            "SubBytes",
            "ShiftRows",
            "AddRoundKey",
        ]
        assert trace["gcm_stream"]["verified_exact_match"] is True
        assert trace["gcm_stream"]["ciphertext_hex"] == actual_ct[: min(16, len(sample))].hex()


def test_encrypt_visualize_endpoint_stores_full_file_and_matches_ciphertext_preview(
    client: TestClient,
) -> None:
    token_a = _register_and_login(client, "viz_a@example.com", "VizPass123!")
    token_b = _register_and_login(client, "viz_b@example.com", "VizPass123!")
    headers_a = {"Authorization": f"Bearer {token_a}"}
    headers_b = {"Authorization": f"Bearer {token_b}"}

    payload = b"DocuSafe Live AES-128-GCM Visualization Test Document With Extra Content."
    resp = client.post(
        "/api/documents/encrypt-visualize",
        headers=headers_a,
        files={"file": ("demo.txt", payload, "text/plain")},
    )
    assert resp.status_code == 201
    assert resp.headers["cache-control"] == "no-store"
    data = resp.json()
    doc_id = data["document"]["id"]
    trace = data["trace"]

    assert trace["gcm_stream"]["verified_exact_match"] is True
    assert trace["plaintext_block"]["hex"] == payload[:16].hex()

    # Live ciphertext preview from stored file/DB matches animation output byte-for-byte
    preview_resp = client.get(f"/api/documents/{doc_id}/ciphertext-preview", headers=headers_a)
    assert preview_resp.status_code == 200
    assert preview_resp.json()["first_block_hex"] == trace["gcm_stream"]["ciphertext_hex"]

    # Non-owner cannot inspect ciphertext preview
    assert client.get(f"/api/documents/{doc_id}/ciphertext-preview", headers=headers_b).status_code == 403

    # Entire file still downloads & decrypts cleanly
    dl_resp = client.get(f"/api/documents/{doc_id}/download", headers=headers_a)
    assert dl_resp.status_code == 200
    assert dl_resp.content == payload


def test_prepare_and_commit_visualize_workflow(client: TestClient) -> None:
    token_a = _register_and_login(client, "stage_a@example.com", "StagePass123!")
    token_b = _register_and_login(client, "stage_b@example.com", "StagePass123!")
    headers_a = {"Authorization": f"Bearer {token_a}"}
    headers_b = {"Authorization": f"Bearer {token_b}"}

    payload = b"ABc12Wrh Staged AES-128-GCM Full File Save Test!"
    prep = client.post(
        "/api/documents/prepare-visualize",
        headers=headers_a,
        files={"file": ("staged.txt", payload, "text/plain")},
    )
    assert prep.status_code == 200
    assert prep.headers["cache-control"] == "no-store"
    prep_data = prep.json()
    preview_id = prep_data["preview_id"]
    trace = prep_data["trace"]

    # W4 uses the round constant. W5 through W7 finish K1.
    assert trace["key_schedule"]["first_expansion"]["target_word"] == "W[4]"
    assert [w["target_word"] for w in trace["key_schedule"]["following_words"]] == [
        "W[5]",
        "W[6]",
        "W[7]",
    ]
    # File is NOT saved in vault yet before clicking Commit!
    assert client.get("/api/documents", headers=headers_a).json()["total"] == 0

    # Non-owner cannot commit another user's staged upload
    assert (
        client.post(f"/api/documents/commit-visualize/{preview_id}", headers=headers_b).status_code
        == 403
    )

    # Owner commits after finishing animation -> file saved & matches animation hex byte-for-byte
    commit = client.post(f"/api/documents/commit-visualize/{preview_id}", headers=headers_a)
    assert commit.status_code == 201
    commit_data = commit.json()
    doc_id = commit_data["document"]["id"]
    assert commit_data["preview"]["first_block_hex"] == trace["gcm_stream"]["ciphertext_hex"]

    # Double-commit rejected (404)
    assert (
        client.post(f"/api/documents/commit-visualize/{preview_id}", headers=headers_a).status_code
        == 404
    )

    # Full file downloads cleanly
    dl = client.get(f"/api/documents/{doc_id}/download", headers=headers_a)
    assert dl.status_code == 200
    assert dl.content == payload


def test_aes128_round_keys() -> None:
    keys, trace = _expand_key_128(bytes(range(16)))
    assert len(trace["initial_words"]) == 4
    assert keys[1].hex() == "d6aa74fdd2af72fadaa678f1d6ab76fe"
    assert keys[10].hex() == "13111d7fe3944a17f307a78b4d2b30c5"


def test_block_demo_known_answer_and_padding() -> None:
    sample = bytes.fromhex("00112233445566778899aabbccddeeff")
    for data in (sample, sample + b"extra", b"ABC", b"A" + bytes(15)):
        demo = build_block_demo(data, bytes(range(16)))
        plain = demo["plaintext_block"]
        assert plain["byte_length"] == min(16, len(data))
        assert bytes.fromhex("".join(plain["hex_bytes"])) == data[:16].ljust(16, bytes(1))
        steps = [step for rnd in demo["rounds"] for step in rnd["steps"]]
        assert len(steps) == 40
        for prev, nxt in zip(steps, steps[1:]):
            assert prev["output_matrix"] == nxt["input_matrix"]
        for matrix, values in (
            (steps[0]["input_matrix"], plain["hex_bytes"]),
            (steps[-1]["output_matrix"], demo["ciphertext_bytes"]),
        ):
            assert [matrix[r][c] for c in range(4) for r in range(4)] == values
        if data.startswith(sample):
            assert "".join(demo["ciphertext_bytes"]).lower() == "69c4e0d86a7b0430d8cdb78070b4c55a"


def test_block_demo_save_preserves_original_file(client: TestClient) -> None:
    token = _register_and_login(client, "block@example.com", "VizPass123!")
    headers = {"Authorization": f"Bearer {token}"}
    prep = client.post(
        "/api/documents/prepare-visualize?block_demo=true", headers=headers,
        files={"file": ("demo.txt", b"ABC", "text/plain")},
    )
    assert prep.status_code == 200
    trace = prep.json()["trace"]
    assert "gcm_stream" not in trace and "counter_block_matrix" not in trace
    assert trace["plaintext_block"]["hex_bytes"] == ["41", "42", "43"] + ["00"] * 13
    saved = client.post(
        "/api/documents/commit-visualize/" + prep.json()["preview_id"], headers=headers
    )
    assert saved.status_code == 201
    doc_id = saved.json()["document"]["id"]
    assert client.get(f"/api/documents/{doc_id}/download", headers=headers).content == b"ABC"


def test_gcm_lesson_is_independent_of_vault(client):
    token = _register_and_login(client, "lesson@example.com", "VizPass123!")
    headers = {"Authorization": f"Bearer {token}"}
    data = b"Hello!"
    prep = client.post("/api/documents/prepare-visualize?gcm_demo=true", headers=headers,
                       files={"file": ("hello.txt", data, "text/plain")}).json()
    trace = prep["trace"]
    key = bytes.fromhex(trace["key_schedule"]["master_dek_hex"])
    demo = AESGCM(key).encrypt(bytes.fromhex(trace["nonce_hex"]), data, None)
    assert demo.hex() == trace["gcm_stream"]["ciphertext_hex"] + trace["gcm_stream"]["auth_tag_hex"]
    saved = client.post("/api/documents/commit-visualize/" + prep["preview_id"], headers=headers).json()
    assert saved["preview"]["first_block_hex"] != demo[:-16].hex()
    doc = saved["document"]["id"]
    assert client.get(f"/api/documents/{doc}/download", headers=headers).content == data
