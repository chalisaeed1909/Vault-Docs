"""Tamper-evident hash-chained + HMAC-SHA256 audit logging and anomaly detection."""

from __future__ import annotations

import hmac
import json
import sqlite3
import uuid
from datetime import timedelta
from typing import Any

from .config import KeyRing, Settings
from .security import hmac_sha256_hex, parse_iso, sha256_hex, utc_iso, utc_now


GENESIS_HASH = "0" * 64

SENSITIVE_KEYS = {
    "password",
    "password_hash",
    "auth_secret",
    "kek",
    "dek",
    "private_key",
    "secret",
    "totp_secret",
    "token",
    "plaintext",
    "content",
    "recovery_code",
}


def sanitize_details(details: dict[str, Any] | None) -> dict[str, Any]:
    """Strip any forbidden credential/key/content keys before writing audit logs."""
    if not details:
        return {}
    clean: dict[str, Any] = {}
    for k, v in details.items():
        if k.lower() in SENSITIVE_KEYS:
            clean[k] = "[REDACTED]"
        elif isinstance(v, dict):
            clean[k] = sanitize_details(v)
        else:
            clean[k] = v
    return clean


def _canonical_entry_bytes(
    seq: int,
    entry_id: str,
    timestamp: str,
    actor_id: str | None,
    actor_username: str | None,
    action: str,
    resource_type: str,
    resource_id: str | None,
    status: str,
    ip_address: str | None,
    details_json: str,
    prev_hash: str,
) -> bytes:
    payload = {
        "seq": seq,
        "id": entry_id,
        "timestamp": timestamp,
        "actor_id": actor_id or "",
        "actor_username": actor_username or "",
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id or "",
        "status": status,
        "ip_address": ip_address or "",
        "details_json": details_json,
        "prev_hash": prev_hash,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def record_audit_event(
    conn: sqlite3.Connection,
    settings: Settings,
    keyring: KeyRing,
    *,
    actor_id: str | None,
    actor_username: str | None,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    status: str = "SUCCESS",
    ip_address: str | None = None,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Append an audit log row chained via SHA-256 and authenticated with external HMAC key."""
    last = conn.execute(
        "SELECT seq, entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    next_seq = (int(last["seq"]) + 1) if last else 1
    prev_hash = str(last["entry_hash"]) if last else GENESIS_HASH

    entry_id = str(uuid.uuid4())
    timestamp = utc_iso()
    safe_details = sanitize_details(details)
    details_json = json.dumps(safe_details, sort_keys=True, separators=(",", ":"))

    canonical = _canonical_entry_bytes(
        seq=next_seq,
        entry_id=entry_id,
        timestamp=timestamp,
        actor_id=actor_id,
        actor_username=actor_username,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        status=status,
        ip_address=ip_address,
        details_json=details_json,
        prev_hash=prev_hash,
    )
    entry_hash = sha256_hex(canonical)
    entry_hmac = hmac_sha256_hex(keyring.audit_hmac_key, entry_hash.encode("ascii"))

    conn.execute(
        """
        INSERT INTO audit_logs (
            seq, id, timestamp, actor_id, actor_username,
            action, resource_type, resource_id, status,
            ip_address, details_json, prev_hash, entry_hash, entry_hmac
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            next_seq,
            entry_id,
            timestamp,
            actor_id,
            actor_username,
            action,
            resource_type,
            resource_id,
            status,
            ip_address,
            details_json,
            prev_hash,
            entry_hash,
            entry_hmac,
        ),
    )

    # Update external anchor and append-only mirror outside SQLite DB to detect tail truncation
    anchor_payload = {
        "last_seq": next_seq,
        "last_entry_hash": entry_hash,
        "anchor_hmac": hmac_sha256_hex(
            keyring.audit_hmac_key, f"{next_seq}:{entry_hash}".encode("ascii")
        ),
    }
    settings.audit_anchor_path.write_text(json.dumps(anchor_payload, indent=2), encoding="utf-8")
    mirror_line = json.dumps(
        {
            "seq": next_seq,
            "id": entry_id,
            "timestamp": timestamp,
            "action": action,
            "status": status,
            "entry_hash": entry_hash,
            "entry_hmac": entry_hmac,
        },
        separators=(",", ":"),
    )
    with settings.audit_mirror_path.open("a", encoding="utf-8") as mf:
        mf.write(mirror_line + "\n")

    return {
        "seq": next_seq,
        "id": entry_id,
        "timestamp": timestamp,
        "action": action,
        "status": status,
        "entry_hash": entry_hash,
    }


def verify_audit_chain(
    conn: sqlite3.Connection,
    settings: Settings,
    keyring: KeyRing,
) -> dict[str, Any]:
    """Verify full hash chain, sequence continuity, external HMACs, and external tail anchor."""
    rows = conn.execute("SELECT * FROM audit_logs ORDER BY seq ASC").fetchall()
    issues: list[dict[str, Any]] = []
    expected_seq = 1
    expected_prev_hash = GENESIS_HASH

    for row in rows:
        seq = int(row["seq"])
        if seq != expected_seq:
            issues.append(
                {
                    "seq": seq,
                    "issue": "SEQUENCE_GAP",
                    "detail": f"Expected seq {expected_seq}, found {seq} (possible deletion).",
                }
            )
            expected_seq = seq

        if row["prev_hash"] != expected_prev_hash:
            issues.append(
                {
                    "seq": seq,
                    "issue": "BROKEN_PREV_HASH",
                    "detail": "prev_hash does not match previous entry_hash.",
                }
            )

        canonical = _canonical_entry_bytes(
            seq=seq,
            entry_id=row["id"],
            timestamp=row["timestamp"],
            actor_id=row["actor_id"],
            actor_username=row["actor_username"],
            action=row["action"],
            resource_type=row["resource_type"],
            resource_id=row["resource_id"],
            status=row["status"],
            ip_address=row["ip_address"],
            details_json=row["details_json"],
            prev_hash=row["prev_hash"],
        )
        recomputed_hash = sha256_hex(canonical)
        if not hmac.compare_digest(recomputed_hash, row["entry_hash"]):
            issues.append(
                {
                    "seq": seq,
                    "issue": "ENTRY_HASH_MISMATCH",
                    "detail": f"Row content at seq {seq} was altered after logging.",
                }
            )

        expected_hmac = hmac_sha256_hex(
            keyring.audit_hmac_key, row["entry_hash"].encode("ascii")
        )
        if not hmac.compare_digest(expected_hmac, row["entry_hmac"]):
            issues.append(
                {
                    "seq": seq,
                    "issue": "HMAC_VERIFICATION_FAILED",
                    "detail": f"HMAC invalid at seq {seq} (fabricated or altered without external key).",
                }
            )

        expected_prev_hash = row["entry_hash"]
        expected_seq += 1

    # Compare against external anchor to catch tail truncation / complete wipe
    if settings.audit_anchor_path.exists():
        anchor = json.loads(settings.audit_anchor_path.read_text(encoding="utf-8"))
        anchor_seq = int(anchor.get("last_seq", 0))
        anchor_hash = str(anchor.get("last_entry_hash", ""))
        expected_anchor_hmac = hmac_sha256_hex(
            keyring.audit_hmac_key, f"{anchor_seq}:{anchor_hash}".encode("ascii")
        )
        if not hmac.compare_digest(expected_anchor_hmac, str(anchor.get("anchor_hmac", ""))):
            issues.append(
                {
                    "seq": anchor_seq,
                    "issue": "EXTERNAL_ANCHOR_INVALID",
                    "detail": "External audit anchor HMAC failed verification.",
                }
            )
        elif not rows and anchor_seq > 0:
            issues.append(
                {
                    "seq": anchor_seq,
                    "issue": "AUDIT_LOG_TRUNCATED",
                    "detail": f"Database audit table is empty while external anchor expects {anchor_seq} entries.",
                }
            )
        elif rows:
            last_row = rows[-1]
            if int(last_row["seq"]) != anchor_seq or not hmac.compare_digest(
                str(last_row["entry_hash"]), anchor_hash
            ):
                issues.append(
                    {
                        "seq": anchor_seq,
                        "issue": "TAIL_MISMATCH_WITH_ANCHOR",
                        "detail": (
                            f"DB tail (seq={last_row['seq']}) disagrees with external anchor "
                            f"(seq={anchor_seq}); tail deletion or rollback detected."
                        ),
                    }
                )

    return {
        "valid": len(issues) == 0,
        "total_entries": len(rows),
        "last_seq": int(rows[-1]["seq"]) if rows else 0,
        "last_entry_hash": rows[-1]["entry_hash"] if rows else GENESIS_HASH,
        "issues": issues,
    }


def detect_suspicious_activity(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Analyze audit log patterns to distinguish legitimate usage from suspicious activity."""
    alerts: list[dict[str, Any]] = []
    now = utc_now()
    window_start = now - timedelta(minutes=15)

    rows = conn.execute(
        "SELECT * FROM audit_logs ORDER BY seq DESC LIMIT 500"
    ).fetchall()

    failed_logins_by_user: dict[str, int] = {}
    denied_docs_by_actor: dict[str, set[str]] = {}

    for row in rows:
        ts = parse_iso(row["timestamp"])
        in_window = ts is not None and ts >= window_start
        action = row["action"]
        status = row["status"]
        actor = row["actor_username"] or row["actor_id"] or "anonymous"

        if action == "AUTH_LOGIN_FAILED" and in_window:
            failed_logins_by_user[actor] = failed_logins_by_user.get(actor, 0) + 1

        if status == "DENIED" and row["resource_type"] == "document" and in_window:
            denied_docs_by_actor.setdefault(actor, set()).add(row["resource_id"] or "unknown")

        if action in ("INTEGRITY_ALERT", "ACCOUNT_LOCKED", "AUDIT_TAMPER_DETECTED"):
            alerts.append(
                {
                    "severity": "HIGH",
                    "type": action,
                    "actor": actor,
                    "resource_id": row["resource_id"],
                    "timestamp": row["timestamp"],
                    "summary": f"Security event {action} recorded on resource {row['resource_id'] or 'system'}.",
                }
            )

    for actor, count in failed_logins_by_user.items():
        if count >= 3:
            alerts.append(
                {
                    "severity": "MEDIUM" if count < 5 else "HIGH",
                    "type": "BRUTE_FORCE_SUSPECTED",
                    "actor": actor,
                    "resource_id": None,
                    "timestamp": utc_iso(now),
                    "summary": f"{count} failed authentication attempts for '{actor}' in the last 15 minutes.",
                }
            )

    for actor, doc_ids in denied_docs_by_actor.items():
        if len(doc_ids) >= 2:
            alerts.append(
                {
                    "severity": "HIGH",
                    "type": "IDOR_OR_ENUMERATION_PROBING",
                    "actor": actor,
                    "resource_id": ", ".join(sorted(doc_ids)[:3]),
                    "timestamp": utc_iso(now),
                    "summary": f"Actor '{actor}' triggered access denials across {len(doc_ids)} distinct documents.",
                }
            )

    return alerts
