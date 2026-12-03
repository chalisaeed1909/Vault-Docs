"""Generate clean light-mode architecture, cryptographic lifecycle, threat model, and DB diagrams."""

from __future__ import annotations

from pathlib import Path
import matplotlib.pyplot as plt
import matplotlib.patches as patches


ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "docs" / "diagrams"


def _box(ax, x, y, w, h, title, body, fc="#ffffff", ec="#cbd5e1", title_color="#0f172a", lw=1.4):
    rect = patches.FancyBboxPatch(
        (x, y), w, h,
        boxstyle="round,pad=0.015,rounding_size=0.018",
        facecolor=fc, edgecolor=ec, linewidth=lw,
    )
    ax.add_patch(rect)
    ax.text(x + w / 2, y + h - 0.030, title, ha="center", va="top",
            fontsize=10, fontweight="bold", color=title_color, family="DejaVu Sans")
    ax.text(x + w / 2, y + h / 2 - 0.018, body, ha="center", va="center",
            fontsize=8.2, color="#334155", family="DejaVu Sans", linespacing=1.35)


def _zone(ax, x, y, w, h, label, ec="#64748b", fc="#f8fafc"):
    rect = patches.FancyBboxPatch(
        (x, y), w, h,
        boxstyle="round,pad=0.01,rounding_size=0.018",
        facecolor=fc, edgecolor=ec, linewidth=1.2, linestyle="--",
    )
    ax.add_patch(rect)
    ax.text(x + 0.012, y + h - 0.016, label, ha="left", va="top",
            fontsize=8.0, fontweight="bold", color=ec, family="DejaVu Sans")


def _arrow(ax, x1, y1, x2, y2, label="", color="#475569", rad=0.0):
    ax.annotate(
        "", xy=(x2, y2), xytext=(x1, y1),
        arrowprops=dict(arrowstyle="-|>", color=color, lw=1.4,
                        connectionstyle=f"arc3,rad={rad}"),
    )
    if label:
        mx, my = (x1 + x2) / 2, (y1 + y2) / 2
        ax.text(mx, my + 0.012, label, ha="center", va="bottom",
                fontsize=7.6, color="#1e293b",
                bbox=dict(boxstyle="round,pad=0.18", facecolor="#ffffff", edgecolor="#e2e8f0", lw=0.7))


def _setup_fig(title: str, subtitle: str):
    fig, ax = plt.subplots(figsize=(13, 7.5), dpi=200)
    fig.patch.set_facecolor("#ffffff")
    ax.set_facecolor("#ffffff")
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")
    ax.text(0.5, 0.968, title, ha="center", va="top", fontsize=14, fontweight="bold", color="#0f172a")
    ax.text(0.5, 0.932, subtitle, ha="center", va="top", fontsize=9.2, color="#64748b")
    return fig, ax


def draw_architecture():
    fig, ax = _setup_fig(
        "Vault-Docs — System Architecture & Trust Boundaries",
        "Zero-Knowledge Client-Side E2EE + Server-Side RBAC/DAC Enforcement + Separated Storage",
    )

    _zone(ax, 0.03, 0.10, 0.27, 0.78, "BOUNDARY 1: CLIENT BROWSER", ec="#059669", fc="#f0fdf4")
    _box(ax, 0.055, 0.63, 0.22, 0.19, "Web UI (HTML/JS SPA)",
         "Auth / MFA / Vault Dashboard\nDocument Viewer & Share Modal\nAdmin Security Console\n(Plaintext lives ONLY here)",
         fc="#ffffff", ec="#6ee7b7", title_color="#065f46")
    _box(ax, 0.055, 0.36, 0.22, 0.22, "Web Crypto Engine",
         "PBKDF2-SHA256 (310k iter)\nAES-256-GCM (Doc & Meta)\nRSA-OAEP-256 (DEK Wrap)\nECDSA P-256 (Sign/Verify)",
         fc="#ffffff", ec="#6ee7b7", title_color="#065f46")
    _box(ax, 0.055, 0.14, 0.22, 0.16, "Ephemeral Client Keys",
         "KEK (never sent to server)\nUnlocked RSA & ECDSA keys\nShare URL #fragment key",
         fc="#ecfdf5", ec="#10b981", title_color="#065f46")

    _zone(ax, 0.35, 0.10, 0.32, 0.78, "BOUNDARY 2: FASTAPI SERVER", ec="#1d4ed8", fc="#eff6ff")
    _box(ax, 0.375, 0.65, 0.27, 0.17, "Security Middleware & Auth",
         "CSP / X-Frame / No-Sniff Headers\nArgon2id + TOTP MFA + Lockout\nHttpOnly Session + CSRF Token",
         fc="#ffffff", ec="#93c5fd", title_color="#1e3a8a")
    _box(ax, 0.375, 0.40, 0.27, 0.20, "RBAC + DAC & Integrity Gate",
         "Per-request ACL Check (owner/editor/viewer)\nUUIDv4 Validation & IDOR Blocking\nSHA-256 + ECDSA Signature Verify\nShare Link Expiry & Download Cap",
         fc="#ffffff", ec="#93c5fd", title_color="#1e3a8a")
    _box(ax, 0.375, 0.14, 0.27, 0.20, "Audit & Anomaly Engine",
         "SHA-256 Hash-Chained Events\nExternal HMAC-SHA256 Signing\nTail Anchor Verification\nIDOR / Brute-Force Detection",
         fc="#fffbeb", ec="#fcd34d", title_color="#92400e")

    _zone(ax, 0.71, 0.10, 0.265, 0.78, "BOUNDARY 3: ISOLATED STORAGE", ec="#6d28d9", fc="#f5f3ff")
    _box(ax, 0.74, 0.63, 0.21, 0.19, "SQLite (data/vaultdocs.db)",
         "Users, Argon2id Hashes, Public JWKs\nEncrypted Private Bundles\nWrapped DEKs & ACL Grants\nHash-Chained audit_logs",
         fc="#ffffff", ec="#c4b5fd", title_color="#4c1d95")
    _box(ax, 0.74, 0.37, 0.21, 0.20, "Blob Store (storage/blobs/)",
         "Opaque <blob_id>.bin Files\nAES-256-GCM Ciphertext Only\nNo Filenames, No Keys\nNo Plaintext Anywhere",
         fc="#ffffff", ec="#c4b5fd", title_color="#4c1d95")
    _box(ax, 0.74, 0.14, 0.21, 0.17, "Key Boundary (keys/)",
         "audit_hmac.key (Outside DB)\nserver_master.key (TOTP AES)\naudit_anchor.json (Tail Lock)",
         fc="#faf5ff", ec="#a855f7", title_color="#581c87")

    _arrow(ax, 0.275, 0.72, 0.375, 0.72, "auth_secret + TLS", "#059669")
    _arrow(ax, 0.275, 0.48, 0.375, 0.48, "Ciphertext + Sig + Wrap", "#059669")
    _arrow(ax, 0.645, 0.72, 0.74, 0.72, "Metadata / ACL", "#1d4ed8")
    _arrow(ax, 0.645, 0.48, 0.74, 0.48, "Encrypted Blob", "#1d4ed8")
    _arrow(ax, 0.645, 0.23, 0.74, 0.23, "HMAC & Anchor", "#b45309")

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT_DIR / "01_system_architecture.png", bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)


def draw_crypto_lifecycle():
    fig, ax = _setup_fig(
        "Vault-Docs — Cryptographic Key Hierarchy & E2EE Lifecycle",
        "Domain-Separated Key Derivation, Envelope Encryption, Sharing, and DEK Rotation on Revocation",
    )

    _box(ax, 0.04, 0.66, 0.20, 0.18, "1. User Passphrase + Salt",
         "16-byte CSPRNG kdf_salt\nPBKDF2-HMAC-SHA256\n310,000 iterations",
         fc="#f0fdf4", ec="#86efac", title_color="#065f46")
    _box(ax, 0.04, 0.38, 0.20, 0.20, "2a. Auth Domain Split",
         "Salt || ':vaultdocs-auth-v1'\nSHA-256 -> auth_secret\nSent to Server -> Argon2id\n(Server never sees password)",
         fc="#eff6ff", ec="#93c5fd", title_color="#1e3a8a")
    _box(ax, 0.04, 0.12, 0.20, 0.20, "2b. KEK Domain Split",
         "Salt || ':vaultdocs-kek-v1'\n256-bit AES-GCM KEK\nNever Leaves Browser\nUnlocks Private Key Bundle",
         fc="#ecfdf5", ec="#34d399", title_color="#065f46")

    _box(ax, 0.30, 0.56, 0.22, 0.28, "3. User Asymmetric Keypairs",
         "RSA-OAEP (2048-bit, SHA-256)\n  -> Wraps/Unwraps DEKs\nECDSA (P-256, SHA-256)\n  -> Signs Doc Digests\n\nPrivate keys encrypted with\nAES-256-GCM(KEK) in DB",
         fc="#f8fafc", ec="#94a3b8", title_color="#0f172a")

    _box(ax, 0.30, 0.14, 0.22, 0.32, "4. Per-Document Encryption",
         "Fresh 256-bit Random DEK\nAES-256-GCM(DEK, IV_doc,\n  AAD = doc_id : version)\nMetadata Encrypted Separately\n  (title, filename, mime, notes)\nSigned: ECDSA(doc|ver|hashes)",
         fc="#f5f3ff", ec="#c4b5fd", title_color="#4c1d95")

    _box(ax, 0.59, 0.56, 0.36, 0.28, "5. Controlled Sharing Paths",
         "A) User-to-User (Owner/Editor/Viewer):\n   Owner unwraps DEK -> wraps with Recipient RSA-OAEP PubKey\n   Stored in document_keys (server checks ACL every request)\n\nB) Expiring Share Link:\n   Owner wraps DEK under 256-bit link_key -> URL #key=...\n   Server enforces expiry, max_downloads & revocation",
         fc="#eff6ff", ec="#93c5fd", title_color="#1e3a8a")

    _box(ax, 0.59, 0.14, 0.36, 0.32, "6. Revocation & Key Rotation",
         "1. Immediate Server Revocation: sets revoked_at on grant\n   -> Subsequent requests blocked (HTTP 403 + Audit Log)\n2. Cryptographic Forward Secrecy (DEK Rotation):\n   -> Owner decrypts doc -> generates fresh DEK_v(n+1)\n   -> Re-encrypts blob + wraps only for active recipients\n   -> Old DEK fails AES-GCM on v(n+1) (InvalidTag)",
         fc="#fffbeb", ec="#fcd34d", title_color="#92400e")

    _arrow(ax, 0.14, 0.66, 0.14, 0.58, "", "#1d4ed8")
    _arrow(ax, 0.24, 0.22, 0.30, 0.64, "Unlocks", "#059669")
    _arrow(ax, 0.41, 0.56, 0.41, 0.46, "Wrap & Sign", "#6d28d9")
    _arrow(ax, 0.52, 0.32, 0.59, 0.68, "DEK Wrap", "#1d4ed8")
    _arrow(ax, 0.52, 0.26, 0.59, 0.26, "Rotate DEK", "#b45309")

    fig.savefig(OUT_DIR / "02_cryptographic_lifecycle.png", bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)


def draw_threat_model():
    fig, ax = _setup_fig(
        "Vault-Docs — STRIDE Threat Model & Defense-in-Depth Mitigations",
        "Identified Assets, Attack Vectors, Trust Boundaries, and Implemented Security Controls",
    )

    _box(ax, 0.04, 0.65, 0.26, 0.21, "Critical Assets Protected",
         "1. Plaintext Document Contents\n2. Sensitive Titles & Filenames\n3. User Passwords, KEKs & PrivKeys\n4. Document DEKs & Share Tokens\n5. Audit Log Integrity & Non-Repudiation",
         fc="#f0fdf4", ec="#86efac", title_color="#065f46")

    _box(ax, 0.04, 0.36, 0.26, 0.23, "Threat Actors",
         "T1: Unauthenticated Outsider\nT2: Malicious Authenticated User (IDOR)\nT3: Curious/Compromised Server Admin\nT4: Storage/DB Dump Attacker\nT5: Tampering / Log-Wiping Insider",
         fc="#fef2f2", ec="#fca5a5", title_color="#991b1b")

    _box(ax, 0.04, 0.09, 0.26, 0.21, "Residual Limitations",
         "- Offline copies downloaded pre-revocation\n- Traffic metadata (sizes, timestamps)\n- Host OS root compromise (keys/ + DB)\nMitigation: DRM, padding, off-host SIEM",
         fc="#fffbeb", ec="#fcd34d", title_color="#92400e")

    threats = [
        ("Spoofing & Brute Force", "Prelogin fake salt prevents user enum;\nArgon2id + 5-attempt lockout + TOTP 2FA", "#1d4ed8", "#eff6ff", 0.72),
        ("Tampering (Blob & Audit)", "AES-256-GCM AAD + SHA-256 + ECDSA P-256;\nSHA-256 hash chain + external HMAC + anchor", "#6d28d9", "#f5f3ff", 0.56),
        ("Repudiation", "Every auth, access, share, revoke, denial &\ntamper alert chained with actor/IP/timestamp", "#059669", "#f0fdf4", 0.40),
        ("Information Disclosure", "Zero-knowledge E2EE: server/admin & disk\nthieves see only ciphertext & wrapped DEKs", "#0f172a", "#f8fafc", 0.24),
        ("Elevation / IDOR / CSRF", "Per-request server ACL check, UUIDv4, CSRF\ntoken header, no UI-only security checks", "#b45309", "#fffbeb", 0.08),
    ]
    for title, desc, ec, fc, y in threats:
        _box(ax, 0.38, y, 0.58, 0.135, title, desc, fc=fc, ec=ec, title_color=ec)
        _arrow(ax, 0.30, 0.47, 0.38, y + 0.068, "", "#dc2626")

    fig.savefig(OUT_DIR / "03_threat_model_dfd.png", bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)


def draw_database_storage():
    fig, ax = _setup_fig(
        "Vault-Docs — Database Schema & Separated Storage Design",
        "Relational Metadata & ACLs in SQLite (data/) vs Ciphertext Blobs (storage/blobs/) vs Server Keys (keys/)",
    )

    _box(ax, 0.03, 0.54, 0.28, 0.32, "users (SQLite)",
         "PK id (UUIDv4) | username | email\nrole ('admin' | 'user') | is_active\npassword_hash (Argon2id of auth_secret)\nkdf_salt_b64 | public_enc_key_jwk\npublic_sign_key_jwk | key_version\nencrypted_private_bundle (AES-GCM)\ntotp_secret_enc | failed_login_count",
         fc="#f8fafc", ec="#94a3b8", title_color="#0f172a")

    _box(ax, 0.03, 0.14, 0.28, 0.32, "sessions & mfa_challenges & recovery",
         "sessions: id, user_id, token_hash (SHA256),\n  csrf_token, mfa_verified, expires_at, revoked_at\nmfa_challenges: id, user_id, token_hash,\n  attempts, expires_at, consumed_at\nrecovery_codes: id, user_id, code_hash,\n  used_at (single-use HMAC-SHA256)",
         fc="#f8fafc", ec="#94a3b8", title_color="#0f172a")

    _box(ax, 0.36, 0.54, 0.29, 0.32, "documents (SQLite)",
         "PK id (UUIDv4) | FK owner_id\nblob_id (UUIDv4 -> storage/blobs/)\nversion | size_bytes | is_deleted\nencrypted_metadata (AES-GCM JSON)\nciphertext_sha256 | metadata_sha256\nsignature_b64 (ECDSA P-256) | signer_id",
         fc="#eff6ff", ec="#93c5fd", title_color="#1e3a8a")

    _box(ax, 0.36, 0.14, 0.29, 0.32, "document_keys & share_links (SQLite)",
         "document_keys (ACL):\n  doc_id, user_id, permission (owner/editor/viewer)\n  wrapped_dek_b64 (RSA-OAEP), expires_at, revoked_at\nshare_links:\n  doc_id, token_hash (SHA-256), wrapped_dek_by_link\n  max_downloads, download_count, expires_at, revoked_at",
         fc="#f0fdf4", ec="#86efac", title_color="#065f46")

    _box(ax, 0.70, 0.54, 0.248, 0.32, "audit_logs (SQLite)",
         "PK seq (AUTOINCREMENT) | id | timestamp\nactor_id | actor_username | ip_address\naction | resource_type | resource_id\nstatus ('SUCCESS'|'DENIED'|'ALERT')\ndetails_json (sanitized, NO secrets)\nprev_hash | entry_hash | entry_hmac",
         fc="#fffbeb", ec="#fcd34d", title_color="#92400e")

    _box(ax, 0.70, 0.30, 0.248, 0.18, "Blob Store (storage/blobs/)",
         "<blob_id>.bin\n12B IV || AES-256-GCM(Ciphertext + Tag)\nCompletely separated from SQLite DB",
         fc="#f5f3ff", ec="#c4b5fd", title_color="#4c1d95")

    _box(ax, 0.70, 0.08, 0.248, 0.17, "Key Boundary (keys/)",
         "audit_hmac.key | server_master.key\naudit_anchor.json | audit_mirror.jsonl",
         fc="#fff7ed", ec="#fdba74", title_color="#9a3412")

    _arrow(ax, 0.31, 0.70, 0.36, 0.70, "owns", "#1d4ed8")
    _arrow(ax, 0.17, 0.54, 0.17, 0.46, "1:N", "#475569")
    _arrow(ax, 0.50, 0.54, 0.50, 0.46, "1:N ACL", "#059669")
    _arrow(ax, 0.65, 0.68, 0.70, 0.40, "blob_id", "#6d28d9")
    _arrow(ax, 0.96, 0.68, 0.96, 0.16, "", "#b45309", rad=-0.22)
    ax.text(0.972, 0.41, "HMAC\nAnchor", ha="center", va="center", fontsize=7.5, color="#92400e",
            bbox=dict(boxstyle="round,pad=0.18", facecolor="#fffbeb", edgecolor="#fcd34d", lw=0.8))

    fig.savefig(OUT_DIR / "04_database_storage_design.png", bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)


if __name__ == "__main__":
    draw_architecture()
    draw_crypto_lifecycle()
    draw_threat_model()
    draw_database_storage()
    print(f"Generated 4 light-mode diagrams in {OUT_DIR}")
