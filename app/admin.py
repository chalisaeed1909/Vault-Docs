"""Security Administrator endpoints: audit inspection, tamper verification, anomaly alerts, user governance."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel

from .audit import detect_suspicious_activity, record_audit_event, verify_audit_chain
from .database import get_db
from .deps import CurrentUser, client_ip, get_app_state, require_admin
from .security import utc_iso


router = APIRouter(prefix="/api/admin", tags=["admin"])


class UserStatusUpdate(BaseModel):
    is_active: bool | None = None
    unlock_account: bool = False
    reset_mfa: bool = False


@router.get("/users")
def list_users(
    request: Request,
    admin_user: CurrentUser = Depends(require_admin),
):
    """List user security metadata without exposing private keys or confidential documents."""
    settings, _ = get_app_state(request)
    with get_db(settings) as conn:
        rows = conn.execute(
            """
            SELECT id, username, email, full_name, role, totp_enabled,
                   is_active, failed_login_count, locked_until, key_version, created_at
            FROM users
            ORDER BY created_at ASC
            """
        ).fetchall()
    return {"users": [dict(r) for r in rows]}


@router.patch("/users/{user_id}")
def update_user_security_state(
    user_id: str,
    payload: UserStatusUpdate,
    request: Request,
    admin_user: CurrentUser = Depends(require_admin),
):
    """Allow admin to suspend/reactivate accounts, clear lockouts, or reset compromised MFA."""
    settings, keyring = get_app_state(request)
    ip = client_ip(request)
    with get_db(settings) as conn:
        target = conn.execute("SELECT id, username FROM users WHERE id = ?", (user_id,)).fetchone()
        if not target:
            raise HTTPException(status_code=404, detail="User not found.")

        updates: list[str] = []
        params: list = []
        actions_taken: dict = {}

        if payload.is_active is not None:
            if target["id"] == admin_user.id and not payload.is_active:
                raise HTTPException(status_code=400, detail="Admin cannot suspend own account.")
            updates.append("is_active = ?")
            params.append(1 if payload.is_active else 0)
            actions_taken["is_active"] = payload.is_active
            if not payload.is_active:
                conn.execute(
                    "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                    (utc_iso(), user_id),
                )

        if payload.unlock_account:
            updates.extend(["failed_login_count = 0", "locked_until = NULL"])
            actions_taken["unlocked"] = True

        if payload.reset_mfa:
            updates.extend(["totp_enabled = 0", "totp_secret_enc = NULL"])
            conn.execute("DELETE FROM recovery_codes WHERE user_id = ?", (user_id,))
            actions_taken["mfa_reset"] = True

        if updates:
            params.append(user_id)
            conn.execute(f"UPDATE users SET {', '.join(updates)} WHERE id = ?", tuple(params))

        record_audit_event(
            conn,
            settings,
            keyring,
            actor_id=admin_user.id,
            actor_username=admin_user.username,
            action="ADMIN_USER_UPDATE",
            resource_type="user",
            resource_id=user_id,
            status="SUCCESS",
            ip_address=ip,
            details={"target_username": target["username"], **actions_taken},
        )
    return {"status": "updated", "user_id": user_id, **actions_taken}


@router.get("/audit-logs")
def get_audit_logs(
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
    status_filter: str | None = Query(default=None),
    admin_user: CurrentUser = Depends(require_admin),
):
    """Return tamper-evident audit trail entries for security investigation."""
    settings, _ = get_app_state(request)
    with get_db(settings) as conn:
        if status_filter and status_filter in {"SUCCESS", "DENIED", "ALERT"}:
            rows = conn.execute(
                "SELECT * FROM audit_logs WHERE status = ? ORDER BY seq DESC LIMIT ?",
                (status_filter, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY seq DESC LIMIT ?",
                (limit,),
            ).fetchall()

    items = []
    for r in rows:
        item = dict(r)
        try:
            item["details"] = json.loads(item["details_json"])
        except Exception:
            item["details"] = {}
        items.append(item)
    return {"logs": items}


@router.get("/audit-verify")
def verify_audit_integrity(
    request: Request,
    admin_user: CurrentUser = Depends(require_admin),
):
    """Verify full audit hash chain, external HMAC signatures, and tail anchor."""
    settings, keyring = get_app_state(request)
    ip = client_ip(request)
    with get_db(settings) as conn:
        verification = verify_audit_chain(conn, settings, keyring)
        if not verification["valid"]:
            record_audit_event(
                conn,
                settings,
                keyring,
                actor_id=admin_user.id,
                actor_username=admin_user.username,
                action="AUDIT_TAMPER_DETECTED",
                resource_type="audit_log",
                resource_id="chain",
                status="ALERT",
                ip_address=ip,
                details={"issue_count": len(verification["issues"])},
            )
    return verification


@router.get("/anomalies")
def get_security_anomalies(
    request: Request,
    admin_user: CurrentUser = Depends(require_admin),
):
    """Return flagged suspicious activity patterns derived from recent audit records."""
    settings, _ = get_app_state(request)
    with get_db(settings) as conn:
        alerts = detect_suspicious_activity(conn)
    return {"alerts": alerts}
