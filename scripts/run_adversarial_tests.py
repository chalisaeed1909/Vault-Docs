"""Execute all 7 Part 3 adversarial scenarios and write structured evidence files."""

from __future__ import annotations

import base64
import json
import sys
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidTag
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.client_crypto import (
    build_encrypted_document_payload,
    decrypt_document_bytes,
    derive_client_secrets,
    unwrap_dek,
    unlock_private_bundle,
    wrap_dek_for_user,
)
from app.config import Settings
from app.database import get_db
from app.main import create_app
from app.seed import seed_demo_environment
from tests.test_unit_security import make_test_settings, register_and_login


def login_seeded(client: TestClient, username: str, password: str):
    pre = client.post("/api/auth/prelogin", json={"username": username}).json()
    auth_secret, kek = derive_client_secrets(password, pre["kdf_salt_b64"])
    res = client.post("/api/auth/login", json={"username": username, "auth_secret": auth_secret}).json()
    ep, sp = unlock_private_bundle(username, kek, res["user"]["encrypted_private_bundle"])
    return {"user": res["user"], "csrf": res["csrf_token"], "enc_priv": ep, "sign_priv": sp}


def run_all_scenarios() -> list[dict]:
    results: list[dict] = []
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)

        # Scenario 1
        s1 = make_test_settings(tmp / "s1")
        seed1 = seed_demo_environment(s1, reset=True)
        priv_id = seed1["documents"][1]
        with TestClient(create_app(s1)) as c:
            outsider = register_and_login(c, "probe_user", "ProbePass!2026", "probe@local", "Probe")
            r1 = c.get(f"/api/documents/{priv_id}")
            r2 = c.get(f"/api/documents/{priv_id}/blob")
            c.post("/api/auth/logout", headers={"X-CSRF-Token": outsider["csrf"]})
            login_seeded(c, "sec_admin", "DemoAdmin!Pass2026")
            r3 = c.get(f"/api/documents/{priv_id}")
            logs = c.get("/api/admin/audit-logs?limit=5").json()["logs"]
            results.append(
                {
                    "scenario": "1. Unauthorized Document Access",
                    "threat_asset": "Confidential Owner Document (Private Policy) targeted by unprivileged user & curious Admin.",
                    "steps": [
                        f"Authenticate unrelated user 'probe_user' and Admin 'sec_admin'.",
                        f"Send GET /api/documents/{priv_id} and GET /api/documents/{priv_id}/blob.",
                    ],
                    "expected": "HTTP 403 Forbidden for both regular outsider and admin; UNAUTHORIZED_DOC_ACCESS logged.",
                    "actual": f"probe_user metadata={r1.status_code}, blob={r2.status_code}; sec_admin metadata={r3.status_code} ({r3.json()['detail']}).",
                    "evidence": f"Latest audit log seq={logs[0]['seq']} action={logs[0]['action']} status={logs[0]['status']} actor={logs[0]['actor_username']}",
                    "limitation": "If an authorized user intentionally exfiltrates decrypted bytes out-of-band, server ACLs cannot prevent offline sharing.",
                }
            )

        # Scenario 2
        s2 = make_test_settings(tmp / "s2")
        seed2 = seed_demo_environment(s2, reset=True)
        shared_id, priv_id2 = seed2["documents"]
        with TestClient(create_app(s2)) as c:
            ed = login_seeded(c, "abuzar", "DemoAbuzar!Pass2026")
            ok_r = c.get(f"/api/documents/{shared_id}")
            idor1 = c.get(f"/api/documents/{priv_id2}")
            idor2 = c.get("/api/documents/00000000-0000-4000-8000-000000000000")
            idor3 = c.get("/api/documents/../../etc/passwd")
            c.post("/api/auth/logout", headers={"X-CSRF-Token": ed["csrf"]})
            login_seeded(c, "sec_admin", "DemoAdmin!Pass2026")
            anomalies = c.get("/api/admin/anomalies").json()["alerts"]
            results.append(
                {
                    "scenario": "2. Identifier Manipulation (IDOR)",
                    "threat_asset": "Other users' documents targeted by replacing doc_id in REST URLs.",
                    "steps": [
                        f"Authenticate 'abuzar', confirm valid GET on shared doc {shared_id[:8]}...",
                        f"Substitute doc_id with private doc {priv_id2[:8]}..., fabricated UUIDv4, and malformed path.",
                    ],
                    "expected": "HTTP 403/404/400 rejection on unauthorized/invalid IDs; IDOR probing alert raised.",
                    "actual": f"shared={ok_r.status_code}, swapped_private={idor1.status_code}, fake_uuid={idor2.status_code}, malformed={idor3.status_code}. Anomaly alert={anomalies[0]['type'] if anomalies else 'none'}.",
                    "evidence": f"Anomalies detected: {json.dumps(anomalies[0]) if anomalies else 'none'}",
                    "limitation": "Differentiating 403 vs 404 reveals whether a UUID exists; uniform 404 responses can further hide object existence.",
                }
            )

        # Scenario 3
        s3 = make_test_settings(tmp / "s3")
        seed3 = seed_demo_environment(s3, reset=True)
        p3 = seed3["documents"][1]
        with get_db(s3) as conn:
            drow = conn.execute("SELECT * FROM documents WHERE id = ?", (p3,)).fetchone()
            urow = conn.execute("SELECT username, role, password_hash FROM users WHERE username='ali_saeed'").fetchone()
        blob_raw = (s3.storage_dir / f"{drow['blob_id']}.bin").read_bytes()
        try:
            decrypt_document_bytes(b"\x01" * 32, p3, 1, blob_raw)
            dec_ok = True
        except InvalidTag:
            dec_ok = False
        results.append(
            {
                "scenario": "3. Storage Exposure (DB & Blob Theft)",
                "threat_asset": "SQLite DB (vaultdocs.db) and encrypted blob file (storage/blobs/*.bin).",
                "steps": [
                    "Read raw encrypted blob bytes and documents/users SQLite rows directly from disk.",
                    "Search for known plaintext ('PRIVATE OWNER DOCUMENT') & title, and attempt raw AES-GCM decryption.",
                ],
                "expected": "Plaintext, document titles, filenames, passwords, and DEKs unreadable; decryption throws InvalidTag.",
                "actual": f"Plaintext in blob={b'PRIVATE OWNER DOCUMENT' in blob_raw}, Title in DB={b'Incident Response' in drow['encrypted_metadata'].encode()}, Auth hash prefix={urow['password_hash'][:10]}, Fake-key decrypt={dec_ok}.",
                "evidence": f"Blob preview hex={blob_raw[:16].hex()}..., DB metadata prefix={drow['encrypted_metadata'][:28]}..., password_hash={urow['password_hash'][:28]}...",
                "limitation": "Metadata leakage: attacker still learns user IDs, sharing graph, ciphertext size (~bytes), and timestamps.",
            }
        )

        # Scenario 4
        s4 = make_test_settings(tmp / "s4")
        seed4 = seed_demo_environment(s4, reset=True)
        sh4 = seed4["documents"][0]
        with get_db(s4) as conn:
            bid4 = conn.execute("SELECT blob_id FROM documents WHERE id = ?", (sh4,)).fetchone()["blob_id"]
        bpath4 = s4.storage_dir / f"{bid4}.bin"
        mod = bytearray(bpath4.read_bytes())
        mod[-1] ^= 0xAA
        bpath4.write_bytes(bytes(mod))
        with TestClient(create_app(s4)) as c:
            own = login_seeded(c, "ali_saeed", "DemoAliSaeed!Pass2026")
            v4 = c.post(f"/api/documents/{sh4}/verify", headers={"X-CSRF-Token": own["csrf"]})
            dl4 = c.get(f"/api/documents/{sh4}/blob")
            c.post("/api/auth/logout", headers={"X-CSRF-Token": own["csrf"]})
            login_seeded(c, "sec_admin", "DemoAdmin!Pass2026")
            alerts4 = c.get("/api/admin/audit-logs?status_filter=ALERT&limit=3").json()["logs"]
            results.append(
                {
                    "scenario": "4. External Document Modification",
                    "threat_asset": "Integrity of stored encrypted document blob on disk.",
                    "steps": [
                        f"Flip 1 byte (XOR 0xAA) at EOF of storage/blobs/{bid4}.bin outside app workflow.",
                        "Invoke POST /api/documents/{id}/verify and GET /api/documents/{id}/blob.",
                    ],
                    "expected": "Server SHA-256 & ECDSA verification detects tampering (HTTP 409) and logs INTEGRITY_ALERT.",
                    "actual": f"verify={v4.status_code} ({v4.json()['detail']}), download={dl4.status_code}.",
                    "evidence": f"Audit ALERT seq={alerts4[0]['seq']} details={alerts4[0]['details_json']}",
                    "limitation": "System detects tampering and prevents delivery of corrupted data, but without redundant backups/version history it cannot auto-repair a corrupted disk blob.",
                }
            )

        # Scenario 5
        s5 = make_test_settings(tmp / "s5")
        seed5 = seed_demo_environment(s5, reset=True)
        sh5 = seed5["documents"][0]
        with TestClient(create_app(s5)) as c:
            vw = login_seeded(c, "ali", "DemoAli!Pass2026")
            vh = {"X-CSRF-Token": vw["csrf"]}
            forged, _ = build_encrypted_document_payload(
                doc_id=sh5, version=2, title="X", filename="x.txt", mime_type="text/plain",
                notes="", plaintext=b"bad", owner_pub_enc_jwk=vw["user"]["public_enc_key_jwk"],
                signer_priv_key=vw["sign_priv"],
            )
            r_put = c.put(
                f"/api/documents/{sh5}",
                json={
                    "expected_version": 1,
                    "encrypted_metadata": forged["encrypted_metadata"],
                    "ciphertext_b64": forged["ciphertext_b64"],
                    "ciphertext_sha256": forged["ciphertext_sha256"],
                    "metadata_sha256": forged["metadata_sha256"],
                    "signature_b64": forged["signature_b64"],
                },
                headers=vh,
            )
            r_sh = c.post(
                f"/api/documents/{sh5}/share",
                json={"recipient_username": "sec_admin", "permission": "viewer", "wrapped_dek_b64": "A" * 32},
                headers=vh,
            )
            r_del = c.delete(f"/api/documents/{sh5}", headers=vh)
            r_adm = c.get("/api/admin/audit-logs")
            c.post("/api/auth/logout", headers=vh)
            login_seeded(c, "sec_admin", "DemoAdmin!Pass2026")
            dlogs = c.get("/api/admin/audit-logs?status_filter=DENIED&limit=5").json()["logs"]
            results.append(
                {
                    "scenario": "5. Privilege Misuse",
                    "threat_asset": "Document integrity/ACL and Admin Console targeted by a Viewer account.",
                    "steps": [
                        "Authenticate 'ali' (viewer-only grant).",
                        "Send PUT (edit), POST /share, DELETE on shared doc, and GET /api/admin/audit-logs.",
                    ],
                    "expected": "All 4 requests rejected with HTTP 403 Forbidden and logged as PRIVILEGE_ESCALATION_ATTEMPT.",
                    "actual": f"PUT={r_put.status_code}, SHARE={r_sh.status_code}, DELETE={r_del.status_code}, ADMIN={r_adm.status_code}.",
                    "evidence": f"Latest DENIED audit entry: action={dlogs[0]['action']} details={dlogs[0]['details_json']}",
                    "limitation": "RBAC+DAC enforces permissions at API boundary; client-side UX only hides buttons for convenience.",
                }
            )

        # Scenario 6
        s6 = make_test_settings(tmp / "s6")
        seed6 = seed_demo_environment(s6, reset=True)
        sh6 = seed6["documents"][0]
        with TestClient(create_app(s6)) as c:
            vw = login_seeded(c, "ali", "DemoAli!Pass2026")
            m1 = c.get(f"/api/documents/{sh6}").json()
            b1 = c.get(f"/api/documents/{sh6}/blob").content
            old_dek = unwrap_dek(vw["enc_priv"], m1["wrapped_dek_b64"])
            plain1 = decrypt_document_bytes(old_dek, sh6, 1, b1)
            c.post("/api/auth/logout", headers={"X-CSRF-Token": vw["csrf"]})

            own = login_seeded(c, "ali_saeed", "DemoAliSaeed!Pass2026")
            oh = {"X-CSRF-Token": own["csrf"]}
            grants = c.get(f"/api/documents/{sh6}/shares").json()["grants"]
            vg = next(g for g in grants if g["username"] == "ali")
            rot, fdek = build_encrypted_document_payload(
                doc_id=sh6, version=2, title="Q4 Security Audit Findings",
                filename="q4.txt", mime_type="text/plain", notes="Revoked viewer",
                plaintext=plain1 + b"\nRevoked v2\n",
                owner_pub_enc_jwk=own["user"]["public_enc_key_jwk"], signer_priv_key=own["sign_priv"],
            )
            wraps = [
                {"user_id": g["user_id"], "wrapped_dek_b64": wrap_dek_for_user(g["public_enc_key_jwk"], fdek)}
                for g in grants if g["user_id"] != vg["user_id"] and not g["revoked_at"]
            ]
            rev_res = c.post(
                f"/api/documents/{sh6}/revoke",
                json={
                    "user_id": vg["user_id"], "rotated_version": 2,
                    "rotated_encrypted_metadata": rot["encrypted_metadata"],
                    "rotated_ciphertext_b64": rot["ciphertext_b64"],
                    "rotated_ciphertext_sha256": rot["ciphertext_sha256"],
                    "rotated_metadata_sha256": rot["metadata_sha256"],
                    "rotated_signature_b64": rot["signature_b64"],
                    "rotated_wrapped_deks": wraps,
                },
                headers=oh,
            )
            c.post("/api/auth/logout", headers=oh)

            login_seeded(c, "ali", "DemoAli!Pass2026")
            post_meta = c.get(f"/api/documents/{sh6}")
            post_blob = c.get(f"/api/documents/{sh6}/blob")
            try:
                decrypt_document_bytes(old_dek, sh6, 2, base64.b64decode(rot["ciphertext_b64"]))
                v2_dec = True
            except InvalidTag:
                v2_dec = False
            results.append(
                {
                    "scenario": "6. Permission Revocation",
                    "threat_asset": "Confidential document accessed after viewer permission is revoked.",
                    "steps": [
                        "Viewer reads & decrypts v1 successfully.",
                        "Owner revokes viewer and rotates DEK to v2.",
                        "Revoked viewer requests GET /api/documents/{id}, /blob, and tries old DEK on v2 ciphertext.",
                    ],
                    "expected": "HTTP 403 Forbidden (REVOKED_USER_ATTEMPT logged) and old DEK fails to decrypt v2.",
                    "actual": f"Revoke DEK rotated={rev_res.json()['dek_rotated']}; post-revoke meta={post_meta.status_code}, blob={post_blob.status_code} ({post_blob.json()['detail']}); old DEK on v2={v2_dec}.",
                    "evidence": f"Revocation response={rev_res.json()}; Denial={post_blob.json()['detail']}",
                    "limitation": "Copies downloaded or screenshotted by the viewer BEFORE revocation remain on the viewer's endpoint (inherent limitation without DRM/watermarking).",
                }
            )

        # Scenario 7
        s7 = make_test_settings(tmp / "s7")
        seed_demo_environment(s7, reset=True)
        with TestClient(create_app(s7)) as c:
            login_seeded(c, "sec_admin", "DemoAdmin!Pass2026")
            before = c.get("/api/admin/audit-verify").json()
            with get_db(s7) as conn:
                conn.execute("UPDATE audit_logs SET status='SUCCESS', action='BENIGN_OP' WHERE seq=3")
            after_mod = c.get("/api/admin/audit-verify").json()
            with get_db(s7) as conn:
                mseq = conn.execute("SELECT MAX(seq) AS m FROM audit_logs").fetchone()["m"]
                conn.execute("DELETE FROM audit_logs WHERE seq=?", (mseq,))
            after_del = c.get("/api/admin/audit-verify").json()
            results.append(
                {
                    "scenario": "7. Audit Trail Tampering",
                    "threat_asset": "Integrity & non-repudiation of audit_logs table.",
                    "steps": [
                        "Verify intact hash chain via GET /api/admin/audit-verify.",
                        "Directly run SQL UPDATE on seq=3, verify chain.",
                        "Directly run SQL DELETE on final row (tail truncation), verify chain against external anchor.",
                    ],
                    "expected": "Modification detected via ENTRY_HASH_MISMATCH + HMAC failure; tail deletion detected via external anchor.",
                    "actual": f"Before valid={clean_val(before)}; after SQL UPDATE valid={after_mod['valid']} ({[i['issue'] for i in after_mod['issues']]}); after SQL DELETE tail valid={after_del['valid']} ({[i['issue'] for i in after_del['issues']]}).",
                    "evidence": json.dumps({"before": before, "after_update": after_mod["issues"][:2], "after_delete": after_del["issues"][:2]}),
                    "limitation": "If an attacker compromises BOTH the SQLite DB and the separate keys/ directory (or root host OS), they could forge HMACs; mitigating this requires off-host WORM/SIEM shipping.",
                }
            )
    return results


def clean_val(d: dict) -> bool:
    return bool(d.get("valid"))


if __name__ == "__main__":
    out_dir = ROOT / "docs"
    out_dir.mkdir(parents=True, exist_ok=True)
    evidence = run_all_scenarios()
    (out_dir / "adversarial_evidence.json").write_text(
        json.dumps(evidence, indent=2), encoding="utf-8"
    )
    lines = []
    for item in evidence:
        lines.append(f"=== {item['scenario']} ===")
        lines.append(f"Threat/Asset: {item['threat_asset']}")
        lines.append("Steps:")
        for st in item["steps"]:
            lines.append(f"  - {st}")
        lines.append(f"Expected: {item['expected']}")
        lines.append(f"Actual: {item['actual']}")
        lines.append(f"Evidence: {item['evidence']}")
        lines.append(f"Limitation & Mitigation: {item['limitation']}")
        lines.append("")
    (out_dir / "adversarial_evidence.txt").write_text("\n".join(lines), encoding="utf-8")
    print(f"Generated evidence for {len(evidence)} scenarios in {out_dir}")
