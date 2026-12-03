"""Automated tests verifying all 7 mandatory Part 3 adversarial security scenarios."""

from __future__ import annotations

import base64
from pathlib import Path

from cryptography.exceptions import InvalidTag
from fastapi.testclient import TestClient

from app.client_crypto import (
    build_encrypted_document_payload,
    decrypt_document_bytes,
    derive_client_secrets,
    generate_client_identity,
    unwrap_dek,
    unlock_private_bundle,
    wrap_dek_for_user,
)
from app.database import get_db
from app.main import create_app
from app.seed import DEMO_ACCOUNTS, seed_demo_environment
from tests.test_unit_security import make_test_settings, register_and_login


def login_seeded_user(client: TestClient, username: str, password: str):
    pre = client.post("/api/auth/prelogin", json={"username": username}).json()
    auth_secret, kek = derive_client_secrets(password, pre["kdf_salt_b64"])
    resp = client.post("/api/auth/login", json={"username": username, "auth_secret": auth_secret})
    assert resp.status_code == 200, resp.text
    data = resp.json()
    enc_priv, sign_priv = unlock_private_bundle(
        username, kek, data["user"]["encrypted_private_bundle"]
    )
    return {
        "user": data["user"],
        "csrf": data["csrf_token"],
        "enc_priv": enc_priv,
        "sign_priv": sign_priv,
    }


def test_scenario_1_unauthorized_document_access(tmp_path: Path):
    settings = make_test_settings(tmp_path)
    seed_res = seed_demo_environment(settings, reset=True)
    private_doc_id = seed_res["documents"][1]  # Owner private doc
    app = create_app(settings)

    with TestClient(app) as client:
        # Both an unrelated user AND the system admin must be blocked
        outsider = register_and_login(client, "outsider1", "OutPass!2026", "out@test.local", "Outsider")
        r_user_meta = client.get(f"/api/documents/{private_doc_id}")
        r_user_blob = client.get(f"/api/documents/{private_doc_id}/blob")
        assert r_user_meta.status_code == 403
        assert r_user_blob.status_code == 403
        client.post("/api/auth/logout", headers={"X-CSRF-Token": outsider["csrf"]})

        login_seeded_user(client, "sec_admin", "DemoAdmin!Pass2026")
        r_admin_meta = client.get(f"/api/documents/{private_doc_id}")
        r_admin_blob = client.get(f"/api/documents/{private_doc_id}/blob")
        assert r_admin_meta.status_code == 403
        assert r_admin_blob.status_code == 403

        logs = client.get("/api/admin/audit-logs?status_filter=DENIED").json()["logs"]
        assert any(l["action"] == "UNAUTHORIZED_DOC_ACCESS" and l["resource_id"] == private_doc_id for l in logs)


def test_scenario_2_identifier_manipulation_idor(tmp_path: Path):
    settings = make_test_settings(tmp_path)
    seed_res = seed_demo_environment(settings, reset=True)
    shared_doc_id, private_doc_id = seed_res["documents"]
    app = create_app(settings)

    with TestClient(app) as client:
        login_seeded_user(client, "abuzar", "DemoAbuzar!Pass2026")
        # Legitimate access to shared doc
        assert client.get(f"/api/documents/{shared_doc_id}").status_code == 200
        # Manipulate doc_id to owner's private doc + fake UUID + path traversal
        assert client.get(f"/api/documents/{private_doc_id}").status_code == 403
        assert client.get("/api/documents/00000000-0000-4000-8000-000000000000").status_code == 404
        assert client.get("/api/documents/not-a-uuid").status_code == 400
        client.post("/api/auth/logout", headers={"X-CSRF-Token": client.get("/api/auth/me").json()["csrf_token"]})

        login_seeded_user(client, "sec_admin", "DemoAdmin!Pass2026")
        anomalies = client.get("/api/admin/anomalies").json()["alerts"]
        assert any(a["type"] == "IDOR_OR_ENUMERATION_PROBING" and a["actor"] == "abuzar" for a in anomalies)


def test_scenario_3_storage_exposure_analysis(tmp_path: Path):
    settings = make_test_settings(tmp_path)
    seed_res = seed_demo_environment(settings, reset=True)
    private_doc_id = seed_res["documents"][1]

    with get_db(settings) as conn:
        doc = conn.execute("SELECT * FROM documents WHERE id = ?", (private_doc_id,)).fetchone()
        user = conn.execute("SELECT * FROM users WHERE username = 'ali_saeed'").fetchone()

    blob_bytes = (settings.storage_dir / f"{doc['blob_id']}.bin").read_bytes()
    # Confidentiality check: plaintext & title absent from raw blob and DB metadata
    assert b"PRIVATE OWNER DOCUMENT" not in blob_bytes
    assert b"Incident Response Playbook" not in doc["encrypted_metadata"].encode("utf-8")
    assert user["password_hash"].startswith("$argon2id$")

    # Attacker brute-trying random AES key fails GCM authentication tag
    fake_key = b"\x00" * 32
    try:
        decrypt_document_bytes(fake_key, private_doc_id, 1, blob_bytes)
        raised = False
    except InvalidTag:
        raised = True
    assert raised is True


def test_scenario_4_external_document_modification_detection(tmp_path: Path):
    settings = make_test_settings(tmp_path)
    seed_res = seed_demo_environment(settings, reset=True)
    shared_doc_id = seed_res["documents"][0]
    app = create_app(settings)

    with get_db(settings) as conn:
        blob_id = conn.execute("SELECT blob_id FROM documents WHERE id = ?", (shared_doc_id,)).fetchone()["blob_id"]

    # Corrupt 1 byte of ciphertext blob directly on disk outside app workflow
    blob_path = settings.storage_dir / f"{blob_id}.bin"
    raw = bytearray(blob_path.read_bytes())
    raw[-1] ^= 0xFF
    blob_path.write_bytes(bytes(raw))

    with TestClient(app) as client:
        owner = login_seeded_user(client, "ali_saeed", "DemoAliSaeed!Pass2026")
        headers = {"X-CSRF-Token": owner["csrf"]}
        v_resp = client.post(f"/api/documents/{shared_doc_id}/verify", headers=headers)
        assert v_resp.status_code == 409
        d_resp = client.get(f"/api/documents/{shared_doc_id}/blob")
        assert d_resp.status_code == 409
        client.post("/api/auth/logout", headers=headers)

        login_seeded_user(client, "sec_admin", "DemoAdmin!Pass2026")
        alerts = client.get("/api/admin/audit-logs?status_filter=ALERT").json()["logs"]
        assert any(a["action"] == "INTEGRITY_ALERT" and a["resource_id"] == shared_doc_id for a in alerts)


def test_scenario_5_privilege_misuse(tmp_path: Path):
    settings = make_test_settings(tmp_path)
    seed_res = seed_demo_environment(settings, reset=True)
    shared_doc_id = seed_res["documents"][0]
    app = create_app(settings)

    with TestClient(app) as client:
        viewer = login_seeded_user(client, "ali", "DemoAli!Pass2026")
        headers = {"X-CSRF-Token": viewer["csrf"]}

        # Viewer attempts editor update
        forged_payload, _ = build_encrypted_document_payload(
            doc_id=shared_doc_id,
            version=2,
            title="Tamper Attempt",
            filename="tamper.txt",
            mime_type="text/plain",
            notes="",
            plaintext=b"Unauthorized edit",
            owner_pub_enc_jwk=viewer["user"]["public_enc_key_jwk"],
            signer_priv_key=viewer["sign_priv"],
        )
        r_edit = client.put(
            f"/api/documents/{shared_doc_id}",
            json={
                "expected_version": 1,
                "encrypted_metadata": forged_payload["encrypted_metadata"],
                "ciphertext_b64": forged_payload["ciphertext_b64"],
                "ciphertext_sha256": forged_payload["ciphertext_sha256"],
                "metadata_sha256": forged_payload["metadata_sha256"],
                "signature_b64": forged_payload["signature_b64"],
            },
            headers=headers,
        )
        assert r_edit.status_code == 403

        # Viewer attempts share, delete, and admin console access
        r_share = client.post(
            f"/api/documents/{shared_doc_id}/share",
            json={"recipient_username": "sec_admin", "permission": "viewer", "wrapped_dek_b64": "A" * 32},
            headers=headers,
        )
        r_del = client.delete(f"/api/documents/{shared_doc_id}", headers=headers)
        r_admin = client.get("/api/admin/audit-logs")
        assert r_share.status_code == 403
        assert r_del.status_code == 403
        assert r_admin.status_code == 403


def test_scenario_6_permission_revocation_and_key_rotation(tmp_path: Path):
    settings = make_test_settings(tmp_path)
    seed_res = seed_demo_environment(settings, reset=True)
    shared_doc_id = seed_res["documents"][0]
    app = create_app(settings)

    with TestClient(app) as client:
        # Viewer initially decrypts v1 successfully
        viewer = login_seeded_user(client, "ali", "DemoAli!Pass2026")
        meta_v1 = client.get(f"/api/documents/{shared_doc_id}").json()
        blob_v1 = client.get(f"/api/documents/{shared_doc_id}/blob").content
        old_dek = unwrap_dek(viewer["enc_priv"], meta_v1["wrapped_dek_b64"])
        plain_v1 = decrypt_document_bytes(old_dek, shared_doc_id, 1, blob_v1)
        assert b"CONFIDENTIAL - INTERNAL SECURITY REPORT" in plain_v1
        client.post("/api/auth/logout", headers={"X-CSRF-Token": viewer["csrf"]})

        # Owner revokes ali and rotates DEK to v2
        owner = login_seeded_user(client, "ali_saeed", "DemoAliSaeed!Pass2026")
        owner_headers = {"X-CSRF-Token": owner["csrf"]}
        shares = client.get(f"/api/documents/{shared_doc_id}/shares").json()["grants"]
        viewer_grant = next(g for g in shares if g["username"] == "ali")

        rotated_payload, fresh_dek = build_encrypted_document_payload(
            doc_id=shared_doc_id,
            version=2,
            title="Q4 Security Audit Findings (Confidential)",
            filename="q4_security_audit_findings.txt",
            mime_type="text/plain",
            notes="Rotated after revocation",
            plaintext=plain_v1 + b"\nAddendum: viewer revoked.\n",
            owner_pub_enc_jwk=owner["user"]["public_enc_key_jwk"],
            signer_priv_key=owner["sign_priv"],
        )
        rotated_wraps = [
            {
                "user_id": g["user_id"],
                "wrapped_dek_b64": wrap_dek_for_user(g["public_enc_key_jwk"], fresh_dek),
            }
            for g in shares
            if g["user_id"] != viewer_grant["user_id"] and not g["revoked_at"]
        ]
        rev = client.post(
            f"/api/documents/{shared_doc_id}/revoke",
            json={
                "user_id": viewer_grant["user_id"],
                "rotated_version": 2,
                "rotated_encrypted_metadata": rotated_payload["encrypted_metadata"],
                "rotated_ciphertext_b64": rotated_payload["ciphertext_b64"],
                "rotated_ciphertext_sha256": rotated_payload["ciphertext_sha256"],
                "rotated_metadata_sha256": rotated_payload["metadata_sha256"],
                "rotated_signature_b64": rotated_payload["signature_b64"],
                "rotated_wrapped_deks": rotated_wraps,
            },
            headers=owner_headers,
        )
        assert rev.status_code == 200
        assert rev.json()["dek_rotated"] is True
        client.post("/api/auth/logout", headers=owner_headers)

        # Revoked viewer is denied API access AND old DEK cannot decrypt v2 ciphertext
        login_seeded_user(client, "ali", "DemoAli!Pass2026")
        assert client.get(f"/api/documents/{shared_doc_id}").status_code == 403
        assert client.get(f"/api/documents/{shared_doc_id}/blob").status_code == 403

        v2_blob = base64.b64decode(rotated_payload["ciphertext_b64"])
        try:
            decrypt_document_bytes(old_dek, shared_doc_id, 2, v2_blob)
            decrypted_with_old = True
        except InvalidTag:
            decrypted_with_old = False
        assert decrypted_with_old is False


def test_scenario_7_audit_tampering_detection(tmp_path: Path):
    settings = make_test_settings(tmp_path)
    seed_demo_environment(settings, reset=True)
    app = create_app(settings)

    with TestClient(app) as client:
        login_seeded_user(client, "sec_admin", "DemoAdmin!Pass2026")
        clean = client.get("/api/admin/audit-verify").json()
        assert clean["valid"] is True

        # Tamper A: modify an existing audit row directly in SQLite
        with get_db(settings) as conn:
            conn.execute("UPDATE audit_logs SET status = 'DENIED' WHERE seq = 2")
        tampered_a = client.get("/api/admin/audit-verify").json()
        assert tampered_a["valid"] is False
        assert any(i["issue"] == "ENTRY_HASH_MISMATCH" for i in tampered_a["issues"])

    # Fresh environment for Tamper B: tail deletion detection via external anchor
    settings2 = make_test_settings(tmp_path / "tail_test")
    seed_demo_environment(settings2, reset=True)
    app2 = create_app(settings2)
    with TestClient(app2) as client2:
        login_seeded_user(client2, "sec_admin", "DemoAdmin!Pass2026")
        with get_db(settings2) as conn:
            max_seq = conn.execute("SELECT MAX(seq) AS m FROM audit_logs").fetchone()["m"]
            conn.execute("DELETE FROM audit_logs WHERE seq = ?", (max_seq,))
        tampered_b = client2.get("/api/admin/audit-verify").json()
        assert tampered_b["valid"] is False
        assert any(i["issue"] == "TAIL_MISMATCH_WITH_ANCHOR" for i in tampered_b["issues"])
