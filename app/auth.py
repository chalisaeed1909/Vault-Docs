"""Authentication, Argon2id verification, TOTP MFA, recovery codes, and session management."""

from __future__ import annotations

import json
import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from .audit import record_audit_event
from .database import get_db
from .deps import CurrentUser, SESSION_COOKIE_NAME, client_ip, get_app_state, get_current_user
from .security import (
    decrypt_server_secret,
    deterministic_prelogin_salt,
    encrypt_server_secret,
    future_iso,
    generate_recovery_codes,
    generate_token,
    generate_totp_secret,
    hash_auth_secret,
    hash_recovery_code,
    parse_iso,
    sha256_hex,
    totp_provisioning_uri,
    utc_iso,
    utc_now,
    verify_auth_secret,
    verify_totp_code,
)


router = APIRouter(prefix="/api/auth", tags=["authentication"])


class PreloginRequest(BaseModel):
    username: str = Field(min_length=2, max_length=64)


class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=40, pattern=r"^[a-zA-Z0-9_.-]+$")
    email: str = Field(min_length=5, max_length=120)
    full_name: str = Field(min_length=2, max_length=80)
    auth_secret: str = Field(min_length=16, max_length=256)
    kdf_salt_b64: str = Field(min_length=12, max_length=128)
    public_enc_key_jwk: str = Field(min_length=20)
    public_sign_key_jwk: str = Field(min_length=20)
    encrypted_private_bundle: str = Field(min_length=20)


class LoginRequest(BaseModel):
    username: str = Field(min_length=2, max_length=64)
    auth_secret: str = Field(min_length=16, max_length=256)


class MfaVerifyRequest(BaseModel):
    challenge_token: str = Field(min_length=16)
    code: str = Field(min_length=4, max_length=32)


class MfaConfirmRequest(BaseModel):
    code: str = Field(min_length=6, max_length=12)


class ChangePasswordRequest(BaseModel):
    current_auth_secret: str = Field(min_length=16, max_length=256)
    new_auth_secret: str = Field(min_length=16, max_length=256)
    new_kdf_salt_b64: str = Field(min_length=12, max_length=128)
    new_encrypted_private_bundle: str = Field(min_length=20)


def _validate_public_jwks(enc_jwk: str, sign_jwk: str) -> None:
    try:
        ej = json.loads(enc_jwk)
        sj = json.loads(sign_jwk)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid JWK JSON.") from exc
    if ej.get("kty") != "RSA" or not ej.get("n") or not ej.get("e"):
        raise HTTPException(status_code=400, detail="Encryption public key must be RSA JWK.")
    if sj.get("kty") != "EC" or sj.get("crv") != "P-256" or not sj.get("x") or not sj.get("y"):
        raise HTTPException(status_code=400, detail="Signing public key must be EC P-256 JWK.")


def _issue_session(
    conn,
    response: Response,
    settings,
    user_row,
    request: Request,
    mfa_verified: bool,
) -> dict:
    raw_token = generate_token(32)
    token_hash = sha256_hex(raw_token.encode("utf-8"))
    csrf_token = generate_token(24)
    session_id = str(uuid.uuid4())
    now = utc_iso()
    expires = future_iso(settings.session_ttl_minutes)

    conn.execute(
        """
        INSERT INTO sessions (
            id, user_id, token_hash, csrf_token, mfa_verified,
            ip_address, user_agent, created_at, expires_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            session_id,
            user_row["id"],
            token_hash,
            csrf_token,
            1 if mfa_verified else 0,
            client_ip(request),
            (request.headers.get("User-Agent") or "")[:200],
            now,
            expires,
        ),
    )

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        httponly=True,
        samesite="lax",
        secure=False,  # Set True behind TLS reverse proxy in production
        max_age=settings.session_ttl_minutes * 60,
        path="/",
    )

    return {
        "mfa_required": False,
        "csrf_token": csrf_token,
        "user": {
            "id": user_row["id"],
            "username": user_row["username"],
            "email": user_row["email"],
            "full_name": user_row["full_name"],
            "role": user_row["role"],
            "totp_enabled": bool(user_row["totp_enabled"]),
            "kdf_salt_b64": user_row["kdf_salt_b64"],
            "public_enc_key_jwk": user_row["public_enc_key_jwk"],
            "public_sign_key_jwk": user_row["public_sign_key_jwk"],
            "encrypted_private_bundle": user_row["encrypted_private_bundle"],
            "key_version": int(user_row["key_version"]),
        },
    }


@router.post("/prelogin")
def prelogin(payload: PreloginRequest, request: Request):
    """Return user's KDF salt, or a deterministic pseudo-salt to block user enumeration."""
    settings, keyring = get_app_state(request)
    username = payload.username.strip()
    with get_db(settings) as conn:
        row = conn.execute(
            "SELECT kdf_salt_b64 FROM users WHERE LOWER(username) = LOWER(?)",
            (username,),
        ).fetchone()
    salt = row["kdf_salt_b64"] if row else deterministic_prelogin_salt(keyring.prelogin_pepper, username)
    return {"kdf_salt_b64": salt}


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, request: Request):
    """Register a standard user with client-generated keys and Argon2id auth hash."""
    _validate_public_jwks(payload.public_enc_key_jwk, payload.public_sign_key_jwk)
    settings, keyring = get_app_state(request)
    username = payload.username.strip()
    email = payload.email.strip().lower()
    user_id = str(uuid.uuid4())
    pw_hash = hash_auth_secret(payload.auth_secret)

    with get_db(settings) as conn:
        existing = conn.execute(
            "SELECT id FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?)",
            (username, email),
        ).fetchone()
        if existing:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Username or email already registered.",
            )

        conn.execute(
            """
            INSERT INTO users (
                id, username, email, full_name, role, password_hash,
                kdf_salt_b64, public_enc_key_jwk, public_sign_key_jwk,
                encrypted_private_bundle, totp_enabled, is_active, created_at
            ) VALUES (?, ?, ?, ?, 'user', ?, ?, ?, ?, ?, 0, 1, ?)
            """,
            (
                user_id,
                username,
                email,
                payload.full_name.strip(),
                pw_hash,
                payload.kdf_salt_b64,
                payload.public_enc_key_jwk,
                payload.public_sign_key_jwk,
                payload.encrypted_private_bundle,
                utc_iso(),
            ),
        )
        record_audit_event(
            conn,
            settings,
            keyring,
            actor_id=user_id,
            actor_username=username,
            action="AUTH_REGISTER",
            resource_type="user",
            resource_id=user_id,
            status="SUCCESS",
            ip_address=client_ip(request),
            details={"role": "user"},
        )

    return {"id": user_id, "username": username, "role": "user"}


@router.post("/login")
def login(payload: LoginRequest, request: Request, response: Response):
    """Verify Argon2id auth_secret, enforce lockout, and either issue session or TOTP challenge."""
    settings, keyring = get_app_state(request)
    username = payload.username.strip()
    ip = client_ip(request)

    with get_db(settings) as conn:
        user = conn.execute(
            "SELECT * FROM users WHERE LOWER(username) = LOWER(?)",
            (username,),
        ).fetchone()

        if not user:
            record_audit_event(
                conn,
                settings,
                keyring,
                actor_id=None,
                actor_username=username,
                action="AUTH_LOGIN_FAILED",
                resource_type="session",
                resource_id=None,
                status="DENIED",
                ip_address=ip,
                details={"reason": "unknown_user"},
            )
            raise HTTPException(status_code=401, detail="Invalid credentials.")

        if int(user["is_active"]) != 1:
            record_audit_event(
                conn,
                settings,
                keyring,
                actor_id=user["id"],
                actor_username=user["username"],
                action="AUTH_LOGIN_FAILED",
                resource_type="user",
                resource_id=user["id"],
                status="DENIED",
                ip_address=ip,
                details={"reason": "account_suspended"},
            )
            raise HTTPException(status_code=403, detail="Account is suspended.")

        locked_until = parse_iso(user["locked_until"])
        if locked_until and locked_until > utc_now():
            raise HTTPException(
                status_code=423,
                detail=f"Account temporarily locked until {user['locked_until']}.",
            )

        if not verify_auth_secret(user["password_hash"], payload.auth_secret):
            new_fails = int(user["failed_login_count"]) + 1
            lock_ts = None
            if new_fails >= settings.max_failed_logins:
                lock_ts = utc_iso(utc_now() + timedelta(minutes=settings.lockout_minutes))
            conn.execute(
                "UPDATE users SET failed_login_count = ?, locked_until = ? WHERE id = ?",
                (new_fails, lock_ts, user["id"]),
            )
            record_audit_event(
                conn,
                settings,
                keyring,
                actor_id=user["id"],
                actor_username=user["username"],
                action="ACCOUNT_LOCKED" if lock_ts else "AUTH_LOGIN_FAILED",
                resource_type="user",
                resource_id=user["id"],
                status="ALERT" if lock_ts else "DENIED",
                ip_address=ip,
                details={"failed_count": new_fails, "locked_until": lock_ts},
            )
            if lock_ts:
                raise HTTPException(
                    status_code=423,
                    detail="Too many failed login attempts. Account temporarily locked.",
                )
            raise HTTPException(status_code=401, detail="Invalid credentials.")

        conn.execute(
            "UPDATE users SET failed_login_count = 0, locked_until = NULL WHERE id = ?",
            (user["id"],),
        )

        if int(user["totp_enabled"]) == 1:
            raw_challenge = generate_token(24)
            conn.execute(
                """
                INSERT INTO mfa_challenges (id, user_id, token_hash, expires_at, ip_address, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    user["id"],
                    sha256_hex(raw_challenge.encode("utf-8")),
                    future_iso(settings.mfa_challenge_ttl_minutes),
                    ip,
                    utc_iso(),
                ),
            )
            record_audit_event(
                conn,
                settings,
                keyring,
                actor_id=user["id"],
                actor_username=user["username"],
                action="MFA_CHALLENGE_ISSUED",
                resource_type="user",
                resource_id=user["id"],
                status="SUCCESS",
                ip_address=ip,
            )
            return {
                "mfa_required": True,
                "challenge_token": raw_challenge,
                "username": user["username"],
            }

        session_data = _issue_session(conn, response, settings, user, request, mfa_verified=True)
        record_audit_event(
            conn,
            settings,
            keyring,
            actor_id=user["id"],
            actor_username=user["username"],
            action="AUTH_LOGIN_SUCCESS",
            resource_type="session",
            resource_id=user["id"],
            status="SUCCESS",
            ip_address=ip,
            details={"mfa": False},
        )
        return session_data


@router.post("/mfa/verify")
def verify_mfa(payload: MfaVerifyRequest, request: Request, response: Response):
    """Complete login by verifying a 6-digit TOTP code or single-use recovery code."""
    settings, keyring = get_app_state(request)
    ip = client_ip(request)
    challenge_hash = sha256_hex(payload.challenge_token.encode("utf-8"))

    with get_db(settings) as conn:
        ch = conn.execute(
            "SELECT * FROM mfa_challenges WHERE token_hash = ?",
            (challenge_hash,),
        ).fetchone()
        if not ch or ch["consumed_at"] is not None:
            raise HTTPException(status_code=401, detail="Invalid MFA challenge.")

        exp = parse_iso(ch["expires_at"])
        if not exp or exp <= utc_now():
            raise HTTPException(status_code=401, detail="MFA challenge expired.")

        if int(ch["attempts"]) >= 5:
            conn.execute(
                "UPDATE mfa_challenges SET consumed_at = ? WHERE id = ?",
                (utc_iso(), ch["id"]),
            )
            raise HTTPException(status_code=429, detail="Too many failed MFA attempts; challenge invalidated.")

        user = conn.execute("SELECT * FROM users WHERE id = ?", (ch["user_id"],)).fetchone()
        if not user or int(user["is_active"]) != 1:
            raise HTTPException(status_code=403, detail="Account unavailable.")

        totp_secret = decrypt_server_secret(
            keyring.server_master_key,
            user["totp_secret_enc"],
            aad=f"totp:{user['id']}",
        )

        verified_method = None
        if verify_totp_code(totp_secret, payload.code):
            verified_method = "totp"
        else:
            rec_hash = hash_recovery_code(keyring.server_master_key, user["id"], payload.code)
            rec = conn.execute(
                """
                SELECT id FROM recovery_codes
                WHERE user_id = ? AND code_hash = ? AND used_at IS NULL
                """,
                (user["id"], rec_hash),
            ).fetchone()
            if rec:
                conn.execute(
                    "UPDATE recovery_codes SET used_at = ? WHERE id = ?",
                    (utc_iso(), rec["id"]),
                )
                verified_method = "recovery_code"

        if not verified_method:
            new_attempts = int(ch["attempts"]) + 1
            conn.execute(
                "UPDATE mfa_challenges SET attempts = ?, consumed_at = CASE WHEN ? >= 5 THEN ? ELSE NULL END WHERE id = ?",
                (new_attempts, new_attempts, utc_iso(), ch["id"]),
            )
            record_audit_event(
                conn,
                settings,
                keyring,
                actor_id=user["id"],
                actor_username=user["username"],
                action="MFA_VERIFY_FAILED",
                resource_type="user",
                resource_id=user["id"],
                status="DENIED",
                ip_address=ip,
                details={"attempt": new_attempts},
            )
            raise HTTPException(status_code=401, detail="Invalid TOTP or recovery code.")

        conn.execute(
            "UPDATE mfa_challenges SET consumed_at = ? WHERE id = ?",
            (utc_iso(), ch["id"]),
        )
        session_data = _issue_session(conn, response, settings, user, request, mfa_verified=True)
        record_audit_event(
            conn,
            settings,
            keyring,
            actor_id=user["id"],
            actor_username=user["username"],
            action="MFA_VERIFY_SUCCESS",
            resource_type="session",
            resource_id=user["id"],
            status="SUCCESS",
            ip_address=ip,
            details={"method": verified_method},
        )
        return session_data


@router.post("/mfa/setup")
def setup_mfa(request: Request, current_user: CurrentUser = Depends(get_current_user)):
    """Generate TOTP secret and single-use recovery codes (pending user confirmation)."""
    settings, keyring = get_app_state(request)
    secret = generate_totp_secret()
    uri = totp_provisioning_uri(secret, current_user.username)
    recovery_codes = generate_recovery_codes(8)
    enc_secret = encrypt_server_secret(
        keyring.server_master_key, secret, aad=f"totp:{current_user.id}"
    )

    with get_db(settings) as conn:
        conn.execute(
            "UPDATE users SET totp_secret_enc = ?, totp_enabled = 0 WHERE id = ?",
            (enc_secret, current_user.id),
        )
        conn.execute("DELETE FROM recovery_codes WHERE user_id = ?", (current_user.id,))
        now = utc_iso()
        for code in recovery_codes:
            conn.execute(
                """
                INSERT INTO recovery_codes (id, user_id, code_hash, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    current_user.id,
                    hash_recovery_code(keyring.server_master_key, current_user.id, code),
                    now,
                ),
            )
        record_audit_event(
            conn,
            settings,
            keyring,
            actor_id=current_user.id,
            actor_username=current_user.username,
            action="MFA_SETUP_INITIATED",
            resource_type="user",
            resource_id=current_user.id,
            status="SUCCESS",
            ip_address=client_ip(request),
        )

    return {
        "secret": secret,
        "provisioning_uri": uri,
        "recovery_codes": recovery_codes,
    }


@router.post("/mfa/confirm")
def confirm_mfa(
    payload: MfaConfirmRequest,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
):
    """Confirm initial TOTP code and activate 2FA enforcement on the account."""
    settings, keyring = get_app_state(request)
    with get_db(settings) as conn:
        user = conn.execute("SELECT totp_secret_enc FROM users WHERE id = ?", (current_user.id,)).fetchone()
        if not user or not user["totp_secret_enc"]:
            raise HTTPException(status_code=400, detail="MFA setup has not been initiated.")
        secret = decrypt_server_secret(
            keyring.server_master_key, user["totp_secret_enc"], aad=f"totp:{current_user.id}"
        )
        if not verify_totp_code(secret, payload.code):
            raise HTTPException(status_code=400, detail="Invalid TOTP verification code.")

        conn.execute("UPDATE users SET totp_enabled = 1 WHERE id = ?", (current_user.id,))
        record_audit_event(
            conn,
            settings,
            keyring,
            actor_id=current_user.id,
            actor_username=current_user.username,
            action="MFA_ENABLED",
            resource_type="user",
            resource_id=current_user.id,
            status="SUCCESS",
            ip_address=client_ip(request),
        )
    return {"totp_enabled": True}


@router.post("/change-password")
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
):
    """Update auth_secret and re-wrapped private key bundle while preserving document DEKs."""
    settings, keyring = get_app_state(request)
    with get_db(settings) as conn:
        user = conn.execute("SELECT password_hash FROM users WHERE id = ?", (current_user.id,)).fetchone()
        if not user or not verify_auth_secret(user["password_hash"], payload.current_auth_secret):
            raise HTTPException(status_code=401, detail="Current password is incorrect.")

        new_hash = hash_auth_secret(payload.new_auth_secret)
        conn.execute(
            """
            UPDATE users
            SET password_hash = ?, kdf_salt_b64 = ?, encrypted_private_bundle = ?,
                key_version = key_version + 1
            WHERE id = ?
            """,
            (new_hash, payload.new_kdf_salt_b64, payload.new_encrypted_private_bundle, current_user.id),
        )
        # Revoke other sessions upon password change
        conn.execute(
            "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND id != ? AND revoked_at IS NULL",
            (utc_iso(), current_user.id, current_user.session_id),
        )
        record_audit_event(
            conn,
            settings,
            keyring,
            actor_id=current_user.id,
            actor_username=current_user.username,
            action="PASSWORD_ROTATED",
            resource_type="user",
            resource_id=current_user.id,
            status="SUCCESS",
            ip_address=client_ip(request),
        )
    return {"status": "password_updated"}


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    current_user: CurrentUser = Depends(get_current_user),
):
    """Revoke current server session and clear session cookie."""
    settings, keyring = get_app_state(request)
    with get_db(settings) as conn:
        conn.execute(
            "UPDATE sessions SET revoked_at = ? WHERE id = ?",
            (utc_iso(), current_user.session_id),
        )
        record_audit_event(
            conn,
            settings,
            keyring,
            actor_id=current_user.id,
            actor_username=current_user.username,
            action="AUTH_LOGOUT",
            resource_type="session",
            resource_id=current_user.session_id,
            status="SUCCESS",
            ip_address=client_ip(request),
        )
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return {"status": "logged_out"}


@router.get("/me")
def me(request: Request, current_user: CurrentUser = Depends(get_current_user)):
    """Return active session user metadata and encrypted key bundle."""
    settings, _ = get_app_state(request)
    with get_db(settings) as conn:
        row = conn.execute(
            """
            SELECT id, username, email, full_name, role, totp_enabled,
                   kdf_salt_b64, public_enc_key_jwk, public_sign_key_jwk,
                   encrypted_private_bundle, key_version
            FROM users WHERE id = ?
            """,
            (current_user.id,),
        ).fetchone()
    return {
        "csrf_token": current_user.csrf_token,
        "user": dict(row),
    }
