"""Unit and integration tests for Vault-Docs security controls."""

from __future__ import annotations

import base64
from datetime import timedelta
from pathlib import Path

import pyotp
import pytest
from fastapi.testclient import TestClient

from app.client_crypto import (
    build_encrypted_document_payload,
    decrypt_document_bytes,
    decrypt_metadata_obj,
    derive_client_secrets,
    encrypt_private_bundle,
    generate_client_identity,
    unwrap_dek,
    unwrap_dek_from_share_link,
    unlock_private_bundle,
    wrap_dek_for_share_link,
    wrap_dek_for_user,
)
from app.config import KeyRing, Settings
from app.database import get_db
from app.main import create_app
from app.security import utc_iso, utc_now


def make_test_settings(tmp_path: Path) -> Settings:
    data_dir = tmp_path / "data"
    storage_dir = tmp_path / "storage" / "blobs"
    keys_dir = tmp_path / "keys"
    return Settings(
        base_dir=tmp_path,
        data_dir=data_dir,
        storage_dir=storage_dir,
        keys_dir=keys_dir,
        db_path=data_dir / "vaultdocs.db",
        audit_hmac_key_path=keys_dir / "audit_hmac.key",
        server_master_key_path=keys_dir / "server_master.key",
        prelogin_pepper_path=keys_dir / "prelogin_pepper.key",
        audit_anchor_path=keys_dir / "audit_anchor.json",
        audit_mirror_path=keys_dir / "audit_mirror.jsonl",
    )


def register_and_login(client: TestClient, username: str, password: str, email: str, full_name: str):
    ident = generate_client_identity(username, password)
    r = client.post(
        "/api/auth/register",
        json={
            "username": username,
            "email": email,
            "full_name": full_name,
            "auth_secret": ident.auth_secret,
            "kdf_salt_b64": ident.kdf_salt_b64,
            "public_enc_key_jwk": ident.public_enc_key_jwk,
            "public_sign_key_jwk": ident.public_sign_key_jwk,
            "encrypted_private_bundle": ident.encrypted_private_bundle,
        },
    )
    assert r.status_code == 201, r.text
    pre = client.post("/api/auth/prelogin", json={"username": username})
    assert pre.status_code == 200
    assert pre.json()["kdf_salt_b64"] == ident.kdf_salt_b64
    auth_secret, kek = derive_client_secrets(password, pre.json()["kdf_salt_b64"])
    login = client.post("/api/auth/login", json={"username": username, "auth_secret": auth_secret})
    assert login.status_code == 200, login.text
    data = login.json()
    enc_priv, sign_priv = unlock_private_bundle(
        username, kek, data["user"]["encrypted_private_bundle"]
    )
    return {
        "user": data["user"],
        "csrf": data["csrf_token"],
        "kek": kek,
        "enc_priv": enc_priv,
        "sign_priv": sign_priv,
        "password": password,
    }


def test_prelogin_prevents_username_enumeration(tmp_path: Path):
    settings = make_test_settings(tmp_path)
    app = create_app(settings)
    with TestClient(app) as client:
        r1 = client.post("/api/auth/prelogin", json={"username": "nonexistent_user_1"})
        r2 = client.post("/api/auth/prelogin", json={"username": "nonexistent_user_1"})
        r3 = client.post("/api/auth/prelogin", json={"username": "nonexistent_user_2"})
        assert r1.status_code == 200
        assert r1.json()["kdf_salt_b64"] == r2.json()["kdf_salt_b64"]
        assert r1.json()["kdf_salt_b64"] != r3.json()["kdf_salt_b64"]


def test_csrf_protection_enforced_on_mutations(tmp_path: Path):
    settings = make_test_settings(tmp_path)
    app = create_app(settings)
    with TestClient(app) as client:
        ctx = register_and_login(client, "alice", "StrongPass!2026", "alice@test.local", "Alice")
        payload, _ = build_encrypted_document_payload(
            title="CSRF Test",
            filename="csrf.txt",
            mime_type="text/plain",
            notes="",
            plaintext=b"hello",
            owner_pub_enc_jwk=ctx["user"]["public_enc_key_jwk"],
            signer_priv_key=ctx["sign_priv"],
        )
        # Missing CSRF header must be denied
        bad = client.post("/api/documents", json=payload)
        assert bad.status_code == 403
        assert "CSRF" in bad.json()["detail"]
        # Valid CSRF header succeeds
        ok = client.post("/api/documents", json=payload, headers={"X-CSRF-Token": ctx["csrf"]})
        assert ok.status_code == 201


def test_totp_mfa_and_recovery_code_flow(tmp_path: Path):
    settings = make_test_settings(tmp_path)
    app = create_app(settings)
    with TestClient(app) as client:
        ctx = register_and_login(client, "bob_mfa", "StrongPass!2026", "bob@test.local", "Bob")
        headers = {"X-CSRF-Token": ctx["csrf"]}
        setup = client.post("/api/auth/mfa/setup", headers=headers)
        assert setup.status_code == 200
        secret = setup.json()["secret"]
        recovery_codes = setup.json()["recovery_codes"]
        assert len(recovery_codes) == 8

        code = pyotp.TOTP(secret).now()
        confirm = client.post("/api/auth/mfa/confirm", json={"code": code}, headers=headers)
        assert confirm.status_code == 200
        assert confirm.json()["totp_enabled"] is True

        client.post("/api/auth/logout", headers=headers)

        # Login now triggers MFA challenge
        pre = client.post("/api/auth/prelogin", json={"username": "bob_mfa"}).json()
        auth_secret, _ = derive_client_secrets("StrongPass!2026", pre["kdf_salt_b64"])
        lres = client.post("/api/auth/login", json={"username": "bob_mfa", "auth_secret": auth_secret})
        assert lres.status_code == 200
        assert lres.json()["mfa_required"] is True
        ch_token = lres.json()["challenge_token"]

        # Unverified session cannot access documents
        assert client.get("/api/documents").status_code == 401

        # Verify using single-use recovery code
        v_ok = client.post("/api/auth/mfa/verify", json={"challenge_token": ch_token, "code": recovery_codes[0]})
        assert v_ok.status_code == 200
        assert v_ok.json()["mfa_required"] is False
        assert client.get("/api/documents").status_code == 200


def test_password_rotation_preserves_document_access(tmp_path: Path):
    settings = make_test_settings(tmp_path)
    app = create_app(settings)
    with TestClient(app) as client:
        ctx = register_and_login(client, "carol", "OldPass!2026", "carol@test.local", "Carol")
        headers = {"X-CSRF-Token": ctx["csrf"]}
        payload, _ = build_encrypted_document_payload(
            title="Key Continuity Doc",
            filename="continuity.txt",
            mime_type="text/plain",
            notes="must survive password change",
            plaintext=b"Secret continuity data",
            owner_pub_enc_jwk=ctx["user"]["public_enc_key_jwk"],
            signer_priv_key=ctx["sign_priv"],
        )
        up = client.post("/api/documents", json=payload, headers=headers)
        assert up.status_code == 201
        doc_id = up.json()["doc_id"]

        # Rotate password and re-wrap private keys with new KEK
        old_auth, _ = derive_client_secrets("OldPass!2026", ctx["user"]["kdf_salt_b64"])
        new_salt = base64.b64encode(b"1234567890abcdef").decode("ascii")
        new_auth, new_kek = derive_client_secrets("NewPass!2026", new_salt)
        new_bundle = encrypt_private_bundle("carol", new_kek, ctx["enc_priv"], ctx["sign_priv"])

        cp = client.post(
            "/api/auth/change-password",
            json={
                "current_auth_secret": old_auth,
                "new_auth_secret": new_auth,
                "new_kdf_salt_b64": new_salt,
                "new_encrypted_private_bundle": new_bundle,
            },
            headers=headers,
        )
        assert cp.status_code == 200
        client.post("/api/auth/logout", headers=headers)

        # Log back in with new password and decrypt existing doc
        pre = client.post("/api/auth/prelogin", json={"username": "carol"}).json()
        a2, k2 = derive_client_secrets("NewPass!2026", pre["kdf_salt_b64"])
        l2 = client.post("/api/auth/login", json={"username": "carol", "auth_secret": a2}).json()
        ep2, _ = unlock_private_bundle("carol", k2, l2["user"]["encrypted_private_bundle"])
        meta = client.get(f"/api/documents/{doc_id}").json()
        blob = client.get(f"/api/documents/{doc_id}/blob").content
        dek = unwrap_dek(ep2, meta["wrapped_dek_b64"])
        assert decrypt_document_bytes(dek, doc_id, 1, blob) == b"Secret continuity data"


def test_share_link_expiry_max_downloads_and_revocation(tmp_path: Path):
    settings = make_test_settings(tmp_path)
    app = create_app(settings)
    with TestClient(app) as client:
        ctx = register_and_login(client, "dave", "DavePass!2026", "dave@test.local", "Dave")
        headers = {"X-CSRF-Token": ctx["csrf"]}
        payload, dek = build_encrypted_document_payload(
            title="External Share",
            filename="ext.txt",
            mime_type="text/plain",
            notes="",
            plaintext=b"Shared via zero-knowledge fragment link",
            owner_pub_enc_jwk=ctx["user"]["public_enc_key_jwk"],
            signer_priv_key=ctx["sign_priv"],
        )
        doc_id = client.post("/api/documents", json=payload, headers=headers).json()["doc_id"]

        link_token = "tok_" + "a" * 28
        link_key_url, wrapped_by_link = wrap_dek_for_share_link(dek)
        created = client.post(
            f"/api/documents/{doc_id}/share-links",
            json={
                "link_token": link_token,
                "wrapped_dek_by_link": wrapped_by_link,
                "expires_at": utc_iso(utc_now() + timedelta(hours=1)),
                "max_downloads": 1,
            },
            headers=headers,
        )
        assert created.status_code == 201
        link_id = created.json()["link_id"]

        # First download succeeds and decrypts via link_key (simulating #key= fragment)
        res1 = client.get(f"/api/share-links/{link_token}/payload")
        assert res1.status_code == 200
        body = res1.json()
        recovered_dek = unwrap_dek_from_share_link(link_key_url, body["wrapped_dek_by_link"])
        meta_obj = decrypt_metadata_obj(recovered_dek, doc_id, 1, body["encrypted_metadata"])
        assert meta_obj["title"] == "External Share"
        plain = decrypt_document_bytes(
            recovered_dek, doc_id, 1, base64.b64decode(body["ciphertext_b64"])
        )
        assert plain == b"Shared via zero-knowledge fragment link"

        # Second download exceeds max_downloads=1
        res2 = client.get(f"/api/share-links/{link_token}/payload")
        assert res2.status_code == 403

        # Revocation blocks any link
        link_token2 = "tok_" + "b" * 28
        _, wrapped_by_link2 = wrap_dek_for_share_link(dek)
        c2 = client.post(
            f"/api/documents/{doc_id}/share-links",
            json={
                "link_token": link_token2,
                "wrapped_dek_by_link": wrapped_by_link2,
                "expires_at": utc_iso(utc_now() + timedelta(hours=1)),
                "max_downloads": 5,
            },
            headers=headers,
        ).json()
        rev = client.delete(f"/api/share-links/{c2['link_id']}", headers=headers)
        assert rev.status_code == 200
        assert client.get(f"/api/share-links/{link_token2}/payload").status_code == 403


def test_audit_logs_never_contain_secrets(tmp_path: Path):
    settings = make_test_settings(tmp_path)
    app = create_app(settings)
    with TestClient(app) as client:
        ctx = register_and_login(client, "eve_audit", "UltraSecretPass!99", "eve@test.local", "Eve")
        headers = {"X-CSRF-Token": ctx["csrf"]}
        secret_text = b"TOP_SECRET_DOCUMENT_PLAINTEXT_MARKER_9911"
        payload, _ = build_encrypted_document_payload(
            title="Classified Title Marker 9911",
            filename="secret.txt",
            mime_type="text/plain",
            notes="",
            plaintext=secret_text,
            owner_pub_enc_jwk=ctx["user"]["public_enc_key_jwk"],
            signer_priv_key=ctx["sign_priv"],
        )
        client.post("/api/documents", json=payload, headers=headers)

    with get_db(settings) as conn:
        rows = conn.execute("SELECT details_json, action FROM audit_logs").fetchall()
        combined = "\n".join(r["details_json"] for r in rows)
        assert "UltraSecretPass!99" not in combined
        assert "TOP_SECRET_DOCUMENT_PLAINTEXT_MARKER_9911" not in combined
        assert "Classified Title Marker 9911" not in combined
        assert ctx["user"]["encrypted_private_bundle"] not in combined


def test_brute_force_login_lockout(tmp_path: Path):
    settings = make_test_settings(tmp_path)
    app = create_app(settings)
    with TestClient(app) as client:
        ctx = register_and_login(client, "lockuser", "RightPass!2026", "lock@test.local", "Lock")
        client.post("/api/auth/logout", headers={"X-CSRF-Token": ctx["csrf"]})
        pre = client.post("/api/auth/prelogin", json={"username": "lockuser"}).json()
        wrong_auth, _ = derive_client_secrets("WrongPass!2026", pre["kdf_salt_b64"])
        for i in range(4):
            r = client.post("/api/auth/login", json={"username": "lockuser", "auth_secret": wrong_auth})
            assert r.status_code == 401
        r5 = client.post("/api/auth/login", json={"username": "lockuser", "auth_secret": wrong_auth})
        assert r5.status_code == 423

