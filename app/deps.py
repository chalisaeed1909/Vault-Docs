"""FastAPI dependencies for session authentication, CSRF protection, and RBAC."""

from __future__ import annotations

import hmac
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request, status

from .audit import record_audit_event
from .config import KeyRing, Settings
from .database import get_db
from .security import parse_iso, sha256_hex, utc_now


SESSION_COOKIE_NAME = "vaultdocs_session"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


@dataclass
class CurrentUser:
    id: str
    username: str
    email: str
    full_name: str
    role: str
    session_id: str
    csrf_token: str
    key_version: int
    totp_enabled: bool
    public_enc_key_jwk: str
    public_sign_key_jwk: str


def get_app_state(request: Request) -> tuple[Settings, KeyRing]:
    """Retrieve Settings and KeyRing attached to FastAPI app state."""
    return request.app.state.settings, request.app.state.keyring


def client_ip(request: Request) -> str:
    """Extract requester IP for audit logging."""
    if request.client and request.client.host:
        return request.client.host
    return "127.0.0.1"


def get_current_user(request: Request) -> CurrentUser:
    """Validate opaque session cookie, expiration, MFA completion, and CSRF header."""
    settings, keyring = get_app_state(request)
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )

    token_hash = sha256_hex(token.encode("utf-8"))
    with get_db(settings) as conn:
        row = conn.execute(
            """
            SELECT
                s.id AS session_id,
                s.csrf_token,
                s.mfa_verified,
                s.expires_at,
                s.revoked_at,
                u.id AS user_id,
                u.username,
                u.email,
                u.full_name,
                u.role,
                u.is_active,
                u.key_version,
                u.totp_enabled,
                u.public_enc_key_jwk,
                u.public_sign_key_jwk
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ?
            """,
            (token_hash,),
        ).fetchone()

        if not row:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired session.",
            )

        expires_at = parse_iso(row["expires_at"])
        if row["revoked_at"] is not None or not expires_at or expires_at <= utc_now():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session expired or revoked.",
            )

        if int(row["is_active"]) != 1:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Account is suspended.",
            )

        if int(row["totp_enabled"]) == 1 and int(row["mfa_verified"]) != 1:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="MFA verification required.",
            )

        if request.method.upper() not in SAFE_METHODS:
            csrf_header = request.headers.get("X-CSRF-Token", "")
            if not csrf_header or not hmac.compare_digest(csrf_header, row["csrf_token"]):
                record_audit_event(
                    conn,
                    settings,
                    keyring,
                    actor_id=row["user_id"],
                    actor_username=row["username"],
                    action="CSRF_VALIDATION_FAILED",
                    resource_type="session",
                    resource_id=row["session_id"],
                    status="DENIED",
                    ip_address=client_ip(request),
                    details={"method": request.method, "path": request.url.path},
                )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="CSRF token missing or invalid.",
                )

        return CurrentUser(
            id=row["user_id"],
            username=row["username"],
            email=row["email"],
            full_name=row["full_name"],
            role=row["role"],
            session_id=row["session_id"],
            csrf_token=row["csrf_token"],
            key_version=int(row["key_version"]),
            totp_enabled=bool(row["totp_enabled"]),
            public_enc_key_jwk=row["public_enc_key_jwk"],
            public_sign_key_jwk=row["public_sign_key_jwk"],
        )


def require_admin(
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
) -> CurrentUser:
    """Enforce admin RBAC boundary and audit unauthorized privilege misuse."""
    if current_user.role != "admin":
        settings, keyring = get_app_state(request)
        with get_db(settings) as conn:
            record_audit_event(
                conn,
                settings,
                keyring,
                actor_id=current_user.id,
                actor_username=current_user.username,
                action="PRIVILEGE_ESCALATION_ATTEMPT",
                resource_type="admin_console",
                resource_id=request.url.path,
                status="DENIED",
                ip_address=client_ip(request),
                details={"actor_role": current_user.role, "path": request.url.path},
            )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privilege required.",
        )
    return current_user
