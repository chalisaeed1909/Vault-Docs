"""Seed sanitized demonstration users and E2EE test documents (no real secrets)."""

from __future__ import annotations

import base64
import uuid

from .audit import record_audit_event
from .client_crypto import build_encrypted_document_payload, generate_client_identity, wrap_dek_for_user
from .config import KeyRing, Settings, get_settings
from .database import get_db, init_db
from .security import hash_auth_secret, sha256_hex, utc_iso


DEMO_ACCOUNTS = [
    {
        "username": "sec_admin",
        "email": "admin@vaultdocs.local",
        "full_name": "System Security Admin",
        "role": "admin",
        "password": "DemoAdmin!Pass2026",
    },
    {
        "username": "ali_saeed",
        "email": "ali.saeed@vaultdocs.local",
        "full_name": "Ali Saeed (Owner)",
        "role": "user",
        "password": "DemoAliSaeed!Pass2026",
    },
    {
        "username": "abuzar",
        "email": "abuzar@vaultdocs.local",
        "full_name": "Abuzar (Editor)",
        "role": "user",
        "password": "DemoAbuzar!Pass2026",
    },
    {
        "username": "ali",
        "email": "ali@vaultdocs.local",
        "full_name": "Ali (Viewer)",
        "role": "user",
        "password": "DemoAli!Pass2026",
    },
]


def seed_demo_environment(settings: Settings | None = None, reset: bool = False) -> dict:
    """Populate database and encrypted storage with reproducible sanitized test data."""
    settings = settings or get_settings()
    if reset:
        if settings.db_path.exists():
            settings.db_path.unlink()
        if settings.audit_anchor_path.exists():
            settings.audit_anchor_path.unlink()
        if settings.audit_mirror_path.exists():
            settings.audit_mirror_path.unlink()
        for blob in settings.storage_dir.glob("*.bin"):
            blob.unlink()

    keyring = KeyRing(settings)
    init_db(settings)

    with get_db(settings) as conn:
        existing_users = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
        if existing_users > 0 and not reset:
            return {"status": "already_seeded", "users": existing_users}

        identities = {}
        user_ids = {}
        now = utc_iso()

        for acct in DEMO_ACCOUNTS:
            uid = str(uuid.uuid4())
            ident = generate_client_identity(acct["username"], acct["password"])
            identities[acct["username"]] = ident
            user_ids[acct["username"]] = uid

            conn.execute(
                """
                INSERT INTO users (
                    id, username, email, full_name, role, password_hash,
                    kdf_salt_b64, public_enc_key_jwk, public_sign_key_jwk,
                    encrypted_private_bundle, totp_enabled, is_active, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 1, ?)
                """,
                (
                    uid,
                    acct["username"],
                    acct["email"],
                    acct["full_name"],
                    acct["role"],
                    hash_auth_secret(ident.auth_secret),
                    ident.kdf_salt_b64,
                    ident.public_enc_key_jwk,
                    ident.public_sign_key_jwk,
                    ident.encrypted_private_bundle,
                    now,
                ),
            )
            record_audit_event(
                conn,
                settings,
                keyring,
                actor_id=uid,
                actor_username=acct["username"],
                action="AUTH_REGISTER",
                resource_type="user",
                resource_id=uid,
                status="SUCCESS",
                ip_address="127.0.0.1",
                details={"role": acct["role"], "seeded": True},
            )

        # Seed two confidential documents owned by ali_saeed
        owner_id = user_ids["ali_saeed"]
        owner_ident = identities["ali_saeed"]
        editor_id = user_ids["abuzar"]
        editor_ident = identities["abuzar"]
        viewer_id = user_ids["ali"]
        viewer_ident = identities["ali"]

        sample_docs = [
            {
                "title": "Q4 Security Audit Findings (Confidential)",
                "filename": "q4_security_audit_findings.txt",
                "mime_type": "text/plain",
                "notes": "Shared with Abuzar (editor) and Ali (viewer).",
                "content": (
                    b"CONFIDENTIAL - INTERNAL SECURITY REPORT\n"
                    b"Project: Vault-Docs CS3002 Prototype\n"
                    b"Status: Zero-knowledge E2EE active. Key wrapping verified.\n"
                    b"Action Items:\n"
                    b"1. Enforce Argon2id auth verification.\n"
                    b"2. Maintain hash-chained + HMAC audit log verification.\n"
                ),
                "shares": [
                    (editor_id, "editor", editor_ident.public_enc_key_jwk),
                    (viewer_id, "viewer", viewer_ident.public_enc_key_jwk),
                ],
            },
            {
                "title": "Incident Response Playbook (Owner Private)",
                "filename": "incident_response_playbook.txt",
                "mime_type": "text/plain",
                "notes": "Private to owner; never shared with admin or other users.",
                "content": (
                    b"PRIVATE OWNER DOCUMENT\n"
                    b"1. Suspend compromised account and revoke active sessions.\n"
                    b"2. Rotate DEKs on affected documents.\n"
                    b"3. Inspect tamper-evident audit chain via admin console.\n"
                ),
                "shares": [],
            },
        ]

        created_doc_ids = []
        for sdoc in sample_docs:
            payload, dek = build_encrypted_document_payload(
                title=sdoc["title"],
                filename=sdoc["filename"],
                mime_type=sdoc["mime_type"],
                notes=sdoc["notes"],
                plaintext=sdoc["content"],
                owner_pub_enc_jwk=owner_ident.public_enc_key_jwk,
                signer_priv_key=owner_ident.sign_private_key,
            )
            blob_id = str(uuid.uuid4())
            blob_bytes = base64.b64decode(payload["ciphertext_b64"])
            (settings.storage_dir / f"{blob_id}.bin").write_bytes(blob_bytes)

            conn.execute(
                """
                INSERT INTO documents (
                    id, owner_id, blob_id, version, size_bytes,
                    encrypted_metadata, ciphertext_sha256, metadata_sha256,
                    signature_b64, signer_id, is_deleted, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                """,
                (
                    payload["doc_id"],
                    owner_id,
                    blob_id,
                    payload["version"],
                    len(blob_bytes),
                    payload["encrypted_metadata"],
                    payload["ciphertext_sha256"],
                    payload["metadata_sha256"],
                    payload["signature_b64"],
                    owner_id,
                    now,
                    now,
                ),
            )
            conn.execute(
                """
                INSERT INTO document_keys (
                    id, doc_id, user_id, permission, wrapped_dek_b64, granted_by, granted_at
                ) VALUES (?, ?, ?, 'owner', ?, ?, ?)
                """,
                (str(uuid.uuid4()), payload["doc_id"], owner_id, payload["wrapped_dek_b64"], owner_id, now),
            )
            record_audit_event(
                conn,
                settings,
                keyring,
                actor_id=owner_id,
                actor_username="ali_saeed",
                action="DOC_UPLOAD",
                resource_type="document",
                resource_id=payload["doc_id"],
                status="SUCCESS",
                ip_address="127.0.0.1",
                details={"version": 1, "size_bytes": len(blob_bytes), "seeded": True},
            )
            for target_uid, perm, target_pub in sdoc["shares"]:
                conn.execute(
                    """
                    INSERT INTO document_keys (
                        id, doc_id, user_id, permission, wrapped_dek_b64, granted_by, granted_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(uuid.uuid4()),
                        payload["doc_id"],
                        target_uid,
                        perm,
                        wrap_dek_for_user(target_pub, dek),
                        owner_id,
                        now,
                    ),
                )
                record_audit_event(
                    conn,
                    settings,
                    keyring,
                    actor_id=owner_id,
                    actor_username="ali_saeed",
                    action="DOC_SHARE",
                    resource_type="document",
                    resource_id=payload["doc_id"],
                    status="SUCCESS",
                    ip_address="127.0.0.1",
                    details={"recipient_id": target_uid, "permission": perm, "seeded": True},
                )
            created_doc_ids.append(payload["doc_id"])

    return {"status": "seeded", "users": len(DEMO_ACCOUNTS), "documents": created_doc_ids}


if __name__ == "__main__":
    result = seed_demo_environment(reset=True)
    print("Seed complete:", result)
