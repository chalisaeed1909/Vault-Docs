"""Document CRUD, server-side DAC/RBAC authorization, integrity checks, and controlled sharing."""

from __future__ import annotations

import base64
import hmac
import json
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from .audit import record_audit_event
from .database import get_db
from .deps import CurrentUser, client_ip, get_app_state, get_current_user
from .security import (
    build_doc_signature_payload,
    parse_iso,
    sha256_hex,
    utc_iso,
    utc_now,
    verify_ecdsa_p256_jwk,
)


router = APIRouter(prefix="/api", tags=["documents"])


class UploadDocumentRequest(BaseModel):
    doc_id: str = Field(min_length=36, max_length=36)
    version: int = Field(default=1, ge=1)
    encrypted_metadata: str = Field(min_length=16)
    wrapped_dek_b64: str = Field(min_length=16)
    ciphertext_b64: str = Field(min_length=16)
    ciphertext_sha256: str = Field(min_length=64, max_length=64)
    metadata_sha256: str = Field(min_length=64, max_length=64)
    signature_b64: str = Field(min_length=32)


class WrappedDekEntry(BaseModel):
    user_id: str
    wrapped_dek_b64: str


class UpdateDocumentRequest(BaseModel):
    expected_version: int = Field(ge=1)
    encrypted_metadata: str = Field(min_length=16)
    ciphertext_b64: str = Field(min_length=16)
    ciphertext_sha256: str = Field(min_length=64, max_length=64)
    metadata_sha256: str = Field(min_length=64, max_length=64)
    signature_b64: str = Field(min_length=32)
    rotated_wrapped_deks: list[WrappedDekEntry] | None = None


class ShareUserRequest(BaseModel):
    recipient_username: str = Field(min_length=2, max_length=40)
    permission: str = Field(pattern=r"^(viewer|editor)$")
    wrapped_dek_b64: str = Field(min_length=16)
    expires_at: str | None = None


class RevokeUserRequest(BaseModel):
    user_id: str
    # Optional cryptographic key rotation so revoked user cannot decrypt future versions
    rotated_version: int | None = None
    rotated_encrypted_metadata: str | None = None
    rotated_ciphertext_b64: str | None = None
    rotated_ciphertext_sha256: str | None = None
    rotated_metadata_sha256: str | None = None
    rotated_signature_b64: str | None = None
    rotated_wrapped_deks: list[WrappedDekEntry] | None = None


class CreateShareLinkRequest(BaseModel):
    link_token: str = Field(min_length=20, max_length=128)
    wrapped_dek_by_link: str = Field(min_length=16)
    expires_at: str
    max_downloads: int = Field(default=5, ge=1, le=100)


def _validate_uuid4(value: str) -> str:
    try:
        parsed = uuid.UUID(value, version=4)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid document identifier format.") from exc
    if str(parsed) != value.lower():
        raise HTTPException(status_code=400, detail="Invalid canonical UUIDv4 document identifier.")
    return str(parsed)


def _decode_b64_and_check_limit(data_b64: str, max_bytes: int) -> bytes:
    try:
        raw = base64.b64decode(data_b64.encode("ascii"), validate=True)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid base64 ciphertext payload.") from exc
    if len(raw) > max_bytes:
        raise HTTPException(status_code=413, detail="Encrypted document exceeds size limit.")
    if len(raw) < 28:  # 12B IV + 16B GCM tag minimum
        raise HTTPException(status_code=400, detail="Ciphertext payload too small for AES-GCM.")
    return raw


def _authorize_document(
    conn,
    settings,
    keyring,
    doc_id: str,
    current_user: CurrentUser,
    allowed_permissions: set[str],
    ip: str,
):
    """Server-side per-operation document ACL check with rich denial auditing."""
    doc_id = _validate_uuid4(doc_id)
    doc = conn.execute(
        """
        SELECT d.*, u.username AS owner_username, s.public_sign_key_jwk AS signer_public_sign_key_jwk
        FROM documents d
        JOIN users u ON u.id = d.owner_id
        JOIN users s ON s.id = d.signer_id
        WHERE d.id = ? AND d.is_deleted = 0
        """,
        (doc_id,),
    ).fetchone()

    if not doc:
        record_audit_event(
            conn,
            settings,
            keyring,
            actor_id=current_user.id,
            actor_username=current_user.username,
            action="UNAUTHORIZED_DOC_ACCESS",
            resource_type="document",
            resource_id=doc_id,
            status="DENIED",
            ip_address=ip,
            details={"reason": "doc_not_found_or_deleted"},
        )
        raise HTTPException(status_code=404, detail="Document not found or access denied.")

    grant = conn.execute(
        "SELECT * FROM document_keys WHERE doc_id = ? AND user_id = ?",
        (doc_id, current_user.id),
    ).fetchone()

    if not grant:
        record_audit_event(
            conn,
            settings,
            keyring,
            actor_id=current_user.id,
            actor_username=current_user.username,
            action="UNAUTHORIZED_DOC_ACCESS",
            resource_type="document",
            resource_id=doc_id,
            status="DENIED",
            ip_address=ip,
            details={"reason": "no_acl_grant", "actor_role": current_user.role},
        )
        raise HTTPException(status_code=403, detail="Access denied: you have no permission on this document.")

    if grant["revoked_at"] is not None:
        record_audit_event(
            conn,
            settings,
            keyring,
            actor_id=current_user.id,
            actor_username=current_user.username,
            action="REVOKED_USER_ATTEMPT",
            resource_type="document",
            resource_id=doc_id,
            status="DENIED",
            ip_address=ip,
            details={"revoked_at": grant["revoked_at"]},
        )
        raise HTTPException(
            status_code=403,
            detail="Access denied: your permission on this document was revoked.",
        )

    exp = parse_iso(grant["expires_at"])
    if exp and exp <= utc_now():
        record_audit_event(
            conn,
            settings,
            keyring,
            actor_id=current_user.id,
            actor_username=current_user.username,
            action="EXPIRED_ACCESS_ATTEMPT",
            resource_type="document",
            resource_id=doc_id,
            status="DENIED",
            ip_address=ip,
            details={"expired_at": grant["expires_at"]},
        )
        raise HTTPException(status_code=403, detail="Access denied: sharing grant has expired.")

    if grant["permission"] not in allowed_permissions:
        record_audit_event(
            conn,
            settings,
            keyring,
            actor_id=current_user.id,
            actor_username=current_user.username,
            action="PRIVILEGE_ESCALATION_ATTEMPT",
            resource_type="document",
            resource_id=doc_id,
            status="DENIED",
            ip_address=ip,
            details={
                "required": sorted(allowed_permissions),
                "actual": grant["permission"],
            },
        )
        raise HTTPException(
            status_code=403,
            detail=f"Permission '{grant['permission']}' cannot perform this operation.",
        )

    return doc, grant


def _verify_blob_and_signature(
    conn,
    settings,
    keyring,
    doc,
    current_user: CurrentUser | None,
    ip: str,
) -> tuple[bytes, dict[str, Any]]:
    """Verify stored blob existence, SHA-256 integrity, and ECDSA P-256 signature."""
    blob_path = settings.storage_dir / f"{doc['blob_id']}.bin"
    if not blob_path.exists():
        record_audit_event(
            conn,
            settings,
            keyring,
            actor_id=current_user.id if current_user else None,
            actor_username=current_user.username if current_user else "share_link",
            action="INTEGRITY_ALERT",
            resource_type="document",
            resource_id=doc["id"],
            status="ALERT",
            ip_address=ip,
            details={"reason": "blob_missing_from_storage", "blob_id": doc["blob_id"]},
        )
        raise HTTPException(status_code=409, detail="Integrity violation: encrypted blob is missing.")

    blob_bytes = blob_path.read_bytes()
    actual_ct_sha = sha256_hex(blob_bytes)
    actual_meta_sha = sha256_hex(doc["encrypted_metadata"].encode("utf-8"))

    ct_match = hmac.compare_digest(actual_ct_sha, doc["ciphertext_sha256"])
    meta_match = hmac.compare_digest(actual_meta_sha, doc["metadata_sha256"])

    sig_payload = build_doc_signature_payload(
        doc["id"], int(doc["version"]), actual_ct_sha, actual_meta_sha
    )
    sig_valid = verify_ecdsa_p256_jwk(
        doc["signer_public_sign_key_jwk"], sig_payload, doc["signature_b64"]
    )

    report = {
        "doc_id": doc["id"],
        "version": int(doc["version"]),
        "ciphertext_sha256_expected": doc["ciphertext_sha256"],
        "ciphertext_sha256_actual": actual_ct_sha,
        "ciphertext_hash_match": ct_match,
        "metadata_hash_match": meta_match,
        "signature_valid": sig_valid,
        "integrity_ok": bool(ct_match and meta_match and sig_valid),
    }

    if not report["integrity_ok"]:
        record_audit_event(
            conn,
            settings,
            keyring,
            actor_id=current_user.id if current_user else None,
            actor_username=current_user.username if current_user else "share_link",
            action="INTEGRITY_ALERT",
            resource_type="document",
            resource_id=doc["id"],
            status="ALERT",
            ip_address=ip,
            details=report,
        )
        raise HTTPException(
            status_code=409,
            detail=(
                "Integrity verification failed: stored ciphertext or metadata has been "
                "modified outside normal application workflow."
            ),
        )

    return blob_bytes, report


@router.get("/users/directory")
def list_user_directory(
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
):
    """Return active users and their public keys for E2EE sharing."""
    settings, _ = get_app_state(request)
    with get_db(settings) as conn:
        rows = conn.execute(
            """
            SELECT id, username, full_name, role, public_enc_key_jwk, public_sign_key_jwk
            FROM users
            WHERE is_active = 1 AND id != ?
            ORDER BY username ASC
            """,
            (current_user.id,),
        ).fetchall()
    return {"users": [dict(r) for r in rows]}


@router.get("/documents")
def list_documents(
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
):
    """List only documents for which current_user has an active, non-expired grant."""
    settings, _ = get_app_state(request)
    now_iso = utc_iso()
    with get_db(settings) as conn:
        rows = conn.execute(
            """
            SELECT
                d.id AS doc_id,
                d.owner_id,
                o.username AS owner_username,
                d.version,
                d.size_bytes,
                d.encrypted_metadata,
                d.ciphertext_sha256,
                d.metadata_sha256,
                d.signature_b64,
                d.signer_id,
                s.username AS signer_username,
                s.public_sign_key_jwk AS signer_public_sign_key_jwk,
                d.created_at,
                d.updated_at,
                dk.permission,
                dk.wrapped_dek_b64,
                dk.expires_at
            FROM document_keys dk
            JOIN documents d ON d.id = dk.doc_id
            JOIN users o ON o.id = d.owner_id
            JOIN users s ON s.id = d.signer_id
            WHERE dk.user_id = ?
              AND dk.revoked_at IS NULL
              AND (dk.expires_at IS NULL OR dk.expires_at > ?)
              AND d.is_deleted = 0
            ORDER BY d.updated_at DESC
            """,
            (current_user.id, now_iso),
        ).fetchall()
    return {"documents": [dict(r) for r in rows]}


@router.post("/documents", status_code=status.HTTP_201_CREATED)
def upload_document(
    payload: UploadDocumentRequest,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
):
    """Persist client-encrypted blob, encrypted metadata, wrapped owner DEK, and ECDSA signature."""
    settings, keyring = get_app_state(request)
    ip = client_ip(request)
    doc_id = _validate_uuid4(payload.doc_id)
    blob_bytes = _decode_b64_and_check_limit(payload.ciphertext_b64, settings.max_upload_bytes)

    actual_ct_sha = sha256_hex(blob_bytes)
    actual_meta_sha = sha256_hex(payload.encrypted_metadata.encode("utf-8"))
    if not hmac.compare_digest(actual_ct_sha, payload.ciphertext_sha256.lower()):
        raise HTTPException(status_code=400, detail="Ciphertext SHA-256 mismatch at upload.")
    if not hmac.compare_digest(actual_meta_sha, payload.metadata_sha256.lower()):
        raise HTTPException(status_code=400, detail="Metadata SHA-256 mismatch at upload.")

    sig_msg = build_doc_signature_payload(doc_id, payload.version, actual_ct_sha, actual_meta_sha)
    if not verify_ecdsa_p256_jwk(current_user.public_sign_key_jwk, sig_msg, payload.signature_b64):
        raise HTTPException(status_code=400, detail="Invalid ECDSA P-256 document signature.")

    blob_id = str(uuid.uuid4())
    blob_path = settings.storage_dir / f"{blob_id}.bin"
    now = utc_iso()

    with get_db(settings) as conn:
        exists = conn.execute("SELECT id FROM documents WHERE id = ?", (doc_id,)).fetchone()
        if exists:
            raise HTTPException(status_code=409, detail="Document ID already exists.")

        blob_path.write_bytes(blob_bytes)
        conn.execute(
            """
            INSERT INTO documents (
                id, owner_id, blob_id, version, size_bytes,
                encrypted_metadata, ciphertext_sha256, metadata_sha256,
                signature_b64, signer_id, is_deleted, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
            """,
            (
                doc_id,
                current_user.id,
                blob_id,
                payload.version,
                len(blob_bytes),
                payload.encrypted_metadata,
                actual_ct_sha,
                actual_meta_sha,
                payload.signature_b64,
                current_user.id,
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
            (str(uuid.uuid4()), doc_id, current_user.id, payload.wrapped_dek_b64, current_user.id, now),
        )
        record_audit_event(
            conn,
            settings,
            keyring,
            actor_id=current_user.id,
            actor_username=current_user.username,
            action="DOC_UPLOAD",
            resource_type="document",
            resource_id=doc_id,
            status="SUCCESS",
            ip_address=ip,
            details={"version": payload.version, "size_bytes": len(blob_bytes)},
        )

    return {"doc_id": doc_id, "version": payload.version, "size_bytes": len(blob_bytes)}


@router.get("/documents/{doc_id}")
def get_document_metadata(
    doc_id: str,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
):
    """Fetch encrypted metadata, wrapped DEK, and signature details for an authorized user."""
    settings, keyring = get_app_state(request)
    ip = client_ip(request)
    with get_db(settings) as conn:
        doc, grant = _authorize_document(
            conn, settings, keyring, doc_id, current_user, {"owner", "editor", "viewer"}, ip
        )
        record_audit_event(
            conn,
            settings,
            keyring,
            actor_id=current_user.id,
            actor_username=current_user.username,
            action="DOC_VIEW_META",
            resource_type="document",
            resource_id=doc["id"],
            status="SUCCESS",
            ip_address=ip,
            details={"permission": grant["permission"]},
        )
        return {
            "doc_id": doc["id"],
            "owner_id": doc["owner_id"],
            "owner_username": doc["owner_username"],
            "version": int(doc["version"]),
            "size_bytes": int(doc["size_bytes"]),
            "encrypted_metadata": doc["encrypted_metadata"],
            "ciphertext_sha256": doc["ciphertext_sha256"],
            "metadata_sha256": doc["metadata_sha256"],
            "signature_b64": doc["signature_b64"],
            "signer_public_sign_key_jwk": doc["signer_public_sign_key_jwk"],
            "permission": grant["permission"],
            "wrapped_dek_b64": grant["wrapped_dek_b64"],
            "created_at": doc["created_at"],
            "updated_at": doc["updated_at"],
        }


@router.get("/documents/{doc_id}/blob")
def download_document_blob(
    doc_id: str,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
):
    """Verify server-side integrity and stream encrypted blob bytes to an authorized user."""
    settings, keyring = get_app_state(request)
    ip = client_ip(request)
    with get_db(settings) as conn:
        doc, grant = _authorize_document(
            conn, settings, keyring, doc_id, current_user, {"owner", "editor", "viewer"}, ip
        )
        blob_bytes, _ = _verify_blob_and_signature(conn, settings, keyring, doc, current_user, ip)
        record_audit_event(
            conn,
            settings,
            keyring,
            actor_id=current_user.id,
            actor_username=current_user.username,
            action="DOC_DOWNLOAD",
            resource_type="document",
            resource_id=doc["id"],
            status="SUCCESS",
            ip_address=ip,
            details={"permission": grant["permission"], "version": int(doc["version"])},
        )
    return Response(
        content=blob_bytes,
        media_type="application/octet-stream",
        headers={
            "Cache-Control": "no-store, no-cache, must-revalidate",
            "Pragma": "no-cache",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post("/documents/{doc_id}/verify")
def verify_document_integrity(
    doc_id: str,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
):
    """Verify SHA-256 and ECDSA P-256 integrity for a document."""
    settings, keyring = get_app_state(request)
    ip = client_ip(request)
    with get_db(settings) as conn:
        doc, _ = _authorize_document(
            conn, settings, keyring, doc_id, current_user, {"owner", "editor", "viewer"}, ip
        )
        _, report = _verify_blob_and_signature(conn, settings, keyring, doc, current_user, ip)
        record_audit_event(
            conn,
            settings,
            keyring,
            actor_id=current_user.id,
            actor_username=current_user.username,
            action="INTEGRITY_VERIFIED",
            resource_type="document",
            resource_id=doc["id"],
            status="SUCCESS",
            ip_address=ip,
            details={"version": int(doc["version"])},
        )
        return report


@router.put("/documents/{doc_id}")
def update_document(
    doc_id: str,
    payload: UpdateDocumentRequest,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
):
    """Update encrypted document content and metadata (editor or owner only)."""
    settings, keyring = get_app_state(request)
    ip = client_ip(request)
    blob_bytes = _decode_b64_and_check_limit(payload.ciphertext_b64, settings.max_upload_bytes)
    actual_ct_sha = sha256_hex(blob_bytes)
    actual_meta_sha = sha256_hex(payload.encrypted_metadata.encode("utf-8"))
    if not hmac.compare_digest(actual_ct_sha, payload.ciphertext_sha256.lower()):
        raise HTTPException(status_code=400, detail="Ciphertext SHA-256 mismatch.")
    if not hmac.compare_digest(actual_meta_sha, payload.metadata_sha256.lower()):
        raise HTTPException(status_code=400, detail="Metadata SHA-256 mismatch.")

    with get_db(settings) as conn:
        doc, grant = _authorize_document(
            conn, settings, keyring, doc_id, current_user, {"owner", "editor"}, ip
        )
        current_version = int(doc["version"])
        if payload.expected_version != current_version:
            raise HTTPException(status_code=409, detail="Document version conflict.")

        new_version = current_version + 1
        sig_msg = build_doc_signature_payload(doc["id"], new_version, actual_ct_sha, actual_meta_sha)
        if not verify_ecdsa_p256_jwk(current_user.public_sign_key_jwk, sig_msg, payload.signature_b64):
            raise HTTPException(status_code=400, detail="Invalid ECDSA signature for updated version.")

        blob_path = settings.storage_dir / f"{doc['blob_id']}.bin"
        blob_path.write_bytes(blob_bytes)
        now = utc_iso()
        conn.execute(
            """
            UPDATE documents
            SET version = ?, size_bytes = ?, encrypted_metadata = ?,
                ciphertext_sha256 = ?, metadata_sha256 = ?,
                signature_b64 = ?, signer_id = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                new_version,
                len(blob_bytes),
                payload.encrypted_metadata,
                actual_ct_sha,
                actual_meta_sha,
                payload.signature_b64,
                current_user.id,
                now,
                doc["id"],
            ),
        )

        if payload.rotated_wrapped_deks:
            for item in payload.rotated_wrapped_deks:
                conn.execute(
                    """
                    UPDATE document_keys SET wrapped_dek_b64 = ?
                    WHERE doc_id = ? AND user_id = ? AND revoked_at IS NULL
                    """,
                    (item.wrapped_dek_b64, doc["id"], item.user_id),
                )

        record_audit_event(
            conn,
            settings,
            keyring,
            actor_id=current_user.id,
            actor_username=current_user.username,
            action="DOC_UPDATE",
            resource_type="document",
            resource_id=doc["id"],
            status="SUCCESS",
            ip_address=ip,
            details={"permission": grant["permission"], "new_version": new_version},
        )
    return {"doc_id": doc["id"], "version": new_version, "size_bytes": len(blob_bytes)}


@router.delete("/documents/{doc_id}")
def delete_document(
    doc_id: str,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
):
    """Soft-delete document record and securely unlink encrypted blob (owner only)."""
    settings, keyring = get_app_state(request)
    ip = client_ip(request)
    with get_db(settings) as conn:
        doc, _ = _authorize_document(
            conn, settings, keyring, doc_id, current_user, {"owner"}, ip
        )
        now = utc_iso()
        conn.execute(
            "UPDATE documents SET is_deleted = 1, updated_at = ? WHERE id = ?",
            (now, doc["id"]),
        )
        conn.execute(
            "UPDATE document_keys SET revoked_at = COALESCE(revoked_at, ?) WHERE doc_id = ?",
            (now, doc["id"]),
        )
        conn.execute(
            "UPDATE share_links SET revoked_at = COALESCE(revoked_at, ?) WHERE doc_id = ?",
            (now, doc["id"]),
        )
        blob_path = settings.storage_dir / f"{doc['blob_id']}.bin"
        if blob_path.exists():
            blob_path.unlink()

        record_audit_event(
            conn,
            settings,
            keyring,
            actor_id=current_user.id,
            actor_username=current_user.username,
            action="DOC_DELETE",
            resource_type="document",
            resource_id=doc["id"],
            status="SUCCESS",
            ip_address=ip,
        )
    return {"status": "deleted", "doc_id": doc["id"]}


@router.get("/documents/{doc_id}/shares")
def list_document_shares(
    doc_id: str,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
):
    """List ACL grants and share links for a document (owner only)."""
    settings, keyring = get_app_state(request)
    ip = client_ip(request)
    with get_db(settings) as conn:
        doc, _ = _authorize_document(
            conn, settings, keyring, doc_id, current_user, {"owner"}, ip
        )
        grants = conn.execute(
            """
            SELECT dk.user_id, u.username, u.full_name, u.public_enc_key_jwk,
                   dk.permission, dk.granted_at, dk.expires_at, dk.revoked_at
            FROM document_keys dk
            JOIN users u ON u.id = dk.user_id
            WHERE dk.doc_id = ?
            ORDER BY dk.granted_at ASC
            """,
            (doc["id"],),
        ).fetchall()
        links = conn.execute(
            """
            SELECT id, permission, max_downloads, download_count, expires_at, revoked_at, created_at
            FROM share_links
            WHERE doc_id = ?
            ORDER BY created_at DESC
            """,
            (doc["id"],),
        ).fetchall()
    return {
        "grants": [dict(g) for g in grants],
        "share_links": [dict(l) for l in links],
    }


@router.post("/documents/{doc_id}/share")
def share_document_with_user(
    doc_id: str,
    payload: ShareUserRequest,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
):
    """Grant or update document access by storing recipient-wrapped DEK (owner only)."""
    settings, keyring = get_app_state(request)
    ip = client_ip(request)

    if payload.expires_at:
        exp_dt = parse_iso(payload.expires_at)
        if not exp_dt or exp_dt <= utc_now():
            raise HTTPException(status_code=400, detail="Expiration time must be in the future.")

    with get_db(settings) as conn:
        doc, _ = _authorize_document(
            conn, settings, keyring, doc_id, current_user, {"owner"}, ip
        )
        recipient = conn.execute(
            "SELECT id, username, is_active FROM users WHERE LOWER(username) = LOWER(?)",
            (payload.recipient_username.strip(),),
        ).fetchone()
        if not recipient or int(recipient["is_active"]) != 1:
            raise HTTPException(status_code=404, detail="Recipient user not found or inactive.")
        if recipient["id"] == current_user.id:
            raise HTTPException(status_code=400, detail="Cannot share document with yourself.")

        now = utc_iso()
        existing = conn.execute(
            "SELECT id FROM document_keys WHERE doc_id = ? AND user_id = ?",
            (doc["id"], recipient["id"]),
        ).fetchone()
        if existing:
            conn.execute(
                """
                UPDATE document_keys
                SET permission = ?, wrapped_dek_b64 = ?, granted_by = ?,
                    granted_at = ?, expires_at = ?, revoked_at = NULL
                WHERE id = ?
                """,
                (
                    payload.permission,
                    payload.wrapped_dek_b64,
                    current_user.id,
                    now,
                    payload.expires_at,
                    existing["id"],
                ),
            )
        else:
            conn.execute(
                """
                INSERT INTO document_keys (
                    id, doc_id, user_id, permission, wrapped_dek_b64,
                    granted_by, granted_at, expires_at, revoked_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)
                """,
                (
                    str(uuid.uuid4()),
                    doc["id"],
                    recipient["id"],
                    payload.permission,
                    payload.wrapped_dek_b64,
                    current_user.id,
                    now,
                    payload.expires_at,
                ),
            )

        record_audit_event(
            conn,
            settings,
            keyring,
            actor_id=current_user.id,
            actor_username=current_user.username,
            action="DOC_SHARE",
            resource_type="document",
            resource_id=doc["id"],
            status="SUCCESS",
            ip_address=ip,
            details={
                "recipient_username": recipient["username"],
                "permission": payload.permission,
                "expires_at": payload.expires_at,
            },
        )
    return {
        "doc_id": doc["id"],
        "recipient_id": recipient["id"],
        "recipient_username": recipient["username"],
        "permission": payload.permission,
    }


@router.post("/documents/{doc_id}/revoke")
def revoke_user_access(
    doc_id: str,
    payload: RevokeUserRequest,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
):
    """Revoke user permission immediately and optionally rotate DEK for remaining recipients."""
    settings, keyring = get_app_state(request)
    ip = client_ip(request)
    with get_db(settings) as conn:
        doc, _ = _authorize_document(
            conn, settings, keyring, doc_id, current_user, {"owner"}, ip
        )
        if payload.user_id == current_user.id:
            raise HTTPException(status_code=400, detail="Owner cannot revoke self.")

        grant = conn.execute(
            """
            SELECT dk.id, u.username, dk.revoked_at
            FROM document_keys dk
            JOIN users u ON u.id = dk.user_id
            WHERE dk.doc_id = ? AND dk.user_id = ?
            """,
            (doc["id"], payload.user_id),
        ).fetchone()
        if not grant:
            raise HTTPException(status_code=404, detail="Recipient grant not found.")

        now = utc_iso()
        key_rotated = False
        rotated_prep = None
        if (
            payload.rotated_ciphertext_b64
            and payload.rotated_encrypted_metadata
            and payload.rotated_ciphertext_sha256
            and payload.rotated_metadata_sha256
            and payload.rotated_signature_b64
        ):
            new_version = int(doc["version"]) + 1
            blob_bytes = _decode_b64_and_check_limit(
                payload.rotated_ciphertext_b64, settings.max_upload_bytes
            )
            ct_sha = sha256_hex(blob_bytes)
            meta_sha = sha256_hex(payload.rotated_encrypted_metadata.encode("utf-8"))
            if not hmac.compare_digest(ct_sha, payload.rotated_ciphertext_sha256.lower()):
                raise HTTPException(status_code=400, detail="Rotated ciphertext SHA-256 mismatch.")
            if not hmac.compare_digest(meta_sha, payload.rotated_metadata_sha256.lower()):
                raise HTTPException(status_code=400, detail="Rotated metadata SHA-256 mismatch.")
            sig_msg = build_doc_signature_payload(doc["id"], new_version, ct_sha, meta_sha)
            if not verify_ecdsa_p256_jwk(
                current_user.public_sign_key_jwk, sig_msg, payload.rotated_signature_b64
            ):
                raise HTTPException(status_code=400, detail="Invalid rotated ECDSA signature.")
            rotated_prep = (new_version, blob_bytes, ct_sha, meta_sha)

        conn.execute(
            "UPDATE document_keys SET revoked_at = ? WHERE id = ?",
            (now, grant["id"]),
        )

        if rotated_prep:
            new_version, blob_bytes, ct_sha, meta_sha = rotated_prep
            blob_path = settings.storage_dir / f"{doc['blob_id']}.bin"
            blob_path.write_bytes(blob_bytes)
            conn.execute(
                """
                UPDATE documents
                SET version = ?, size_bytes = ?, encrypted_metadata = ?,
                    ciphertext_sha256 = ?, metadata_sha256 = ?,
                    signature_b64 = ?, signer_id = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    new_version,
                    len(blob_bytes),
                    payload.rotated_encrypted_metadata,
                    ct_sha,
                    meta_sha,
                    payload.rotated_signature_b64,
                    current_user.id,
                    now,
                    doc["id"],
                ),
            )
            if payload.rotated_wrapped_deks:
                for item in payload.rotated_wrapped_deks:
                    if item.user_id != payload.user_id:
                        conn.execute(
                            """
                            UPDATE document_keys SET wrapped_dek_b64 = ?
                            WHERE doc_id = ? AND user_id = ? AND revoked_at IS NULL
                            """,
                            (item.wrapped_dek_b64, doc["id"], item.user_id),
                        )
            key_rotated = True

        record_audit_event(
            conn,
            settings,
            keyring,
            actor_id=current_user.id,
            actor_username=current_user.username,
            action="DOC_REVOKE",
            resource_type="document",
            resource_id=doc["id"],
            status="SUCCESS",
            ip_address=ip,
            details={
                "revoked_user_id": payload.user_id,
                "revoked_username": grant["username"],
                "dek_rotated": key_rotated,
            },
        )
    return {
        "doc_id": doc["id"],
        "revoked_user_id": payload.user_id,
        "dek_rotated": key_rotated,
    }


@router.post("/documents/{doc_id}/share-links", status_code=status.HTTP_201_CREATED)
def create_share_link(
    doc_id: str,
    payload: CreateShareLinkRequest,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
):
    """Create an expiring, download-capped, revocable share link (fragment holds decryption key)."""
    settings, keyring = get_app_state(request)
    ip = client_ip(request)
    exp_dt = parse_iso(payload.expires_at)
    if not exp_dt or exp_dt <= utc_now():
        raise HTTPException(status_code=400, detail="Link expiration must be in the future.")

    link_id = str(uuid.uuid4())
    token_hash = sha256_hex(payload.link_token.encode("utf-8"))

    with get_db(settings) as conn:
        doc, _ = _authorize_document(
            conn, settings, keyring, doc_id, current_user, {"owner"}, ip
        )
        conn.execute(
            """
            INSERT INTO share_links (
                id, doc_id, created_by, token_hash, wrapped_dek_by_link,
                permission, max_downloads, download_count, expires_at, created_at
            ) VALUES (?, ?, ?, ?, ?, 'viewer', ?, 0, ?, ?)
            """,
            (
                link_id,
                doc["id"],
                current_user.id,
                token_hash,
                payload.wrapped_dek_by_link,
                payload.max_downloads,
                payload.expires_at,
                utc_iso(),
            ),
        )
        record_audit_event(
            conn,
            settings,
            keyring,
            actor_id=current_user.id,
            actor_username=current_user.username,
            action="SHARE_LINK_CREATED",
            resource_type="share_link",
            resource_id=link_id,
            status="SUCCESS",
            ip_address=ip,
            details={
                "doc_id": doc["id"],
                "max_downloads": payload.max_downloads,
                "expires_at": payload.expires_at,
            },
        )
    return {"link_id": link_id, "expires_at": payload.expires_at, "max_downloads": payload.max_downloads}


@router.delete("/share-links/{link_id}")
def revoke_share_link(
    link_id: str,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
):
    """Revoke an active share link (document owner only)."""
    settings, keyring = get_app_state(request)
    ip = client_ip(request)
    with get_db(settings) as conn:
        row = conn.execute(
            """
            SELECT sl.*, d.owner_id
            FROM share_links sl
            JOIN documents d ON d.id = sl.doc_id
            WHERE sl.id = ?
            """,
            (link_id,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Share link not found.")
        if row["owner_id"] != current_user.id:
            record_audit_event(
                conn,
                settings,
                keyring,
                actor_id=current_user.id,
                actor_username=current_user.username,
                action="PRIVILEGE_ESCALATION_ATTEMPT",
                resource_type="share_link",
                resource_id=link_id,
                status="DENIED",
                ip_address=ip,
            )
            raise HTTPException(status_code=403, detail="Only document owner may revoke share links.")

        conn.execute(
            "UPDATE share_links SET revoked_at = ? WHERE id = ?",
            (utc_iso(), link_id),
        )
        record_audit_event(
            conn,
            settings,
            keyring,
            actor_id=current_user.id,
            actor_username=current_user.username,
            action="SHARE_LINK_REVOKED",
            resource_type="share_link",
            resource_id=link_id,
            status="SUCCESS",
            ip_address=ip,
            details={"doc_id": row["doc_id"]},
        )
    return {"status": "revoked", "link_id": link_id}


@router.get("/share-links/{link_token}/payload")
def access_share_link_payload(link_token: str, request: Request, response: Response):
    """Validate share-link expiry, revocation, and download limit before returning ciphertext."""
    settings, keyring = get_app_state(request)
    ip = client_ip(request)
    token_hash = sha256_hex(link_token.encode("utf-8"))

    with get_db(settings) as conn:
        link = conn.execute(
            "SELECT * FROM share_links WHERE token_hash = ?",
            (token_hash,),
        ).fetchone()
        if not link:
            raise HTTPException(status_code=404, detail="Share link invalid or not found.")
        if link["revoked_at"] is not None:
            record_audit_event(
                conn,
                settings,
                keyring,
                actor_id=None,
                actor_username="link_bearer",
                action="SHARE_LINK_DENIED",
                resource_type="share_link",
                resource_id=link["id"],
                status="DENIED",
                ip_address=ip,
                details={"reason": "revoked"},
            )
            raise HTTPException(status_code=403, detail="Share link has been revoked.")

        exp = parse_iso(link["expires_at"])
        if not exp or exp <= utc_now():
            raise HTTPException(status_code=403, detail="Share link has expired.")

        if int(link["download_count"]) >= int(link["max_downloads"]):
            raise HTTPException(status_code=403, detail="Share link download limit reached.")

        doc = conn.execute(
            """
            SELECT d.*, s.public_sign_key_jwk AS signer_public_sign_key_jwk
            FROM documents d
            JOIN users s ON s.id = d.signer_id
            WHERE d.id = ? AND d.is_deleted = 0
            """,
            (link["doc_id"],),
        ).fetchone()
        if not doc:
            raise HTTPException(status_code=404, detail="Document unavailable.")

        blob_bytes, _ = _verify_blob_and_signature(conn, settings, keyring, doc, None, ip)
        new_count = int(link["download_count"]) + 1
        conn.execute(
            "UPDATE share_links SET download_count = ? WHERE id = ?",
            (new_count, link["id"]),
        )
        record_audit_event(
            conn,
            settings,
            keyring,
            actor_id=None,
            actor_username="link_bearer",
            action="SHARE_LINK_ACCESS",
            resource_type="share_link",
            resource_id=link["id"],
            status="SUCCESS",
            ip_address=ip,
            details={"doc_id": doc["id"], "download_count": new_count},
        )

    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
    response.headers["Referrer-Policy"] = "no-referrer"
    return {
        "doc_id": doc["id"],
        "version": int(doc["version"]),
        "encrypted_metadata": doc["encrypted_metadata"],
        "wrapped_dek_by_link": link["wrapped_dek_by_link"],
        "ciphertext_b64": base64.b64encode(blob_bytes).decode("ascii"),
        "ciphertext_sha256": doc["ciphertext_sha256"],
        "metadata_sha256": doc["metadata_sha256"],
        "signature_b64": doc["signature_b64"],
        "signer_public_sign_key_jwk": doc["signer_public_sign_key_jwk"],
        "remaining_downloads": int(link["max_downloads"]) - new_count,
    }
