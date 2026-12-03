"""Generate the DOCX technical report, PPTX presentation, and clean submission ZIP."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Inches, Pt, RGBColor
from pptx import Presentation
from pptx.dml.color import RGBColor as PptxRGB
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches as PptxInches, Pt as PptxPt


ROOT = Path(__file__).resolve().parent.parent
PROJECT_PARENT = ROOT.parent
DIAGRAMS_DIR = ROOT / "docs" / "diagrams"
SCREENSHOTS_DIR = ROOT / "docs" / "screenshots"
EVIDENCE_JSON = ROOT / "docs" / "adversarial_evidence.json"

DOCX_OUT = PROJECT_PARENT / "23F-3094_23F-3106_23F-3010_IS_Project.docx"
PDF_OUT = PROJECT_PARENT / "23F-3094_23F-3106_23F-3010_IS_Project.pdf"
PPTX_OUT = PROJECT_PARENT / "Vault-Docs_Presentation.pptx"
ZIP_OUT = PROJECT_PARENT / "Vault-Docs_Submission.zip"


def _set_cell_shading(cell, fill_hex: str) -> None:
    shading = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{fill_hex}"/>')
    cell._tc.get_or_add_tcPr().append(shading)


def _set_table_borders(table, color: str = "CBD5E1") -> None:
    tbl_pr = table._tbl.tblPr
    borders = parse_xml(
        f'<w:tblBorders {nsdecls("w")}>'
        f'<w:top w:val="single" w:sz="4" w:space="0" w:color="{color}"/>'
        f'<w:bottom w:val="single" w:sz="4" w:space="0" w:color="{color}"/>'
        f'<w:insideH w:val="single" w:sz="4" w:space="0" w:color="{color}"/>'
        f'<w:left w:val="single" w:sz="4" w:space="0" w:color="{color}"/>'
        f'<w:right w:val="single" w:sz="4" w:space="0" w:color="{color}"/>'
        f'<w:insideV w:val="single" w:sz="4" w:space="0" w:color="{color}"/>'
        f"</w:tblBorders>"
    )
    tbl_pr.append(borders)


def _add_heading(doc: Document, text: str, level: int = 1):
    h = doc.add_heading(text, level=level)
    for run in h.runs:
        run.font.name = "Calibri"
        if level == 1:
            run.font.color.rgb = RGBColor(15, 23, 42)
            run.font.size = Pt(16)
        elif level == 2:
            run.font.color.rgb = RGBColor(2, 132, 199)
            run.font.size = Pt(13)
        else:
            run.font.color.rgb = RGBColor(30, 41, 59)
            run.font.size = Pt(11.5)
    return h


def _add_styled_table(doc: Document, headers: list[str], rows: list[list[str]], col_widths: list[float] | None = None):
    table = doc.add_table(rows=1 + len(rows), cols=len(headers))
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    tbl_layout = parse_xml(f'<w:tblLayout {nsdecls("w")} w:type="fixed"/>')
    table._tbl.tblPr.append(tbl_layout)
    _set_table_borders(table)

    def _wrap_long_tokens(val: str) -> str:
        # Insert soft breaks inside long unspaced JSON/hex tokens so fixed columns stay clean
        out = []
        for token in str(val).split(" "):
            if len(token) > 56:
                chunks = [token[i:i + 56] for i in range(0, len(token), 56)]
                out.append("\n".join(chunks))
            else:
                out.append(token)
        return " ".join(out)

    hdr_cells = table.rows[0].cells
    for idx, text in enumerate(headers):
        _set_cell_shading(hdr_cells[idx], "0F172A")
        p = hdr_cells[idx].paragraphs[0]
        p.paragraph_format.space_before = Pt(3)
        p.paragraph_format.space_after = Pt(3)
        r = p.add_run(text)
        r.bold = True
        r.font.size = Pt(9.5)
        r.font.color.rgb = RGBColor(248, 250, 252)

    for r_idx, row_vals in enumerate(rows):
        row_cells = table.rows[r_idx + 1].cells
        bg = "F8FAFC" if r_idx % 2 == 1 else "FFFFFF"
        for c_idx, val in enumerate(row_vals):
            _set_cell_shading(row_cells[c_idx], bg)
            p = row_cells[c_idx].paragraphs[0]
            p.paragraph_format.space_before = Pt(3)
            p.paragraph_format.space_after = Pt(3)
            r = p.add_run(_wrap_long_tokens(str(val)))
            r.font.size = Pt(9.2)
            r.font.color.rgb = RGBColor(30, 41, 59)

    if col_widths:
        for row in table.rows:
            for idx, width in enumerate(col_widths):
                row.cells[idx].width = Inches(width)
    doc.add_paragraph()
    return table


def _add_figure(doc: Document, img_path: Path, caption: str, width_in: float = 6.3):
    if not img_path.exists():
        doc.add_paragraph(f"[Missing image: {img_path.name}]")
        return
    p_img = doc.add_paragraph()
    p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_img.add_run().add_picture(str(img_path), width=Inches(width_in))
    p_cap = doc.add_paragraph()
    p_cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p_cap.add_run(caption)
    r.italic = True
    r.font.size = Pt(9)
    r.font.color.rgb = RGBColor(100, 116, 139)


def build_docx(evidence: list[dict]) -> None:
    build_docx_to(evidence, str(DOCX_OUT))


def build_docx_to(evidence: list[dict], out_path: str) -> None:
    doc = Document()
    for section in doc.sections:
        section.top_margin = Inches(0.8)
        section.bottom_margin = Inches(0.8)
        section.left_margin = Inches(0.85)
        section.right_margin = Inches(0.85)

    normal_style = doc.styles["Normal"]
    normal_style.font.name = "Calibri"
    normal_style.font.size = Pt(10.5)
    normal_style.font.color.rgb = RGBColor(30, 41, 59)

    # ==================== COVER PAGE ====================
    p_inst = doc.add_paragraph()
    p_inst.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r_inst = p_inst.add_run("National University of Computer & Emerging Sciences (FAST-NUCES)\nChiniot – Faisalabad Campus")
    r_inst.bold = True
    r_inst.font.size = Pt(14)
    r_inst.font.color.rgb = RGBColor(15, 23, 42)

    doc.add_paragraph()
    p_course = doc.add_paragraph()
    p_course.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r_course = p_course.add_run("CS3002 – Information Security\nSemester Project Report")
    r_course.bold = True
    r_course.font.size = Pt(15)
    r_course.font.color.rgb = RGBColor(2, 132, 199)

    doc.add_paragraph()
    p_title = doc.add_paragraph()
    p_title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r_title = p_title.add_run("Vault-Docs\nDesign and Implementation of a Zero-Knowledge Secure Document Management System")
    r_title.bold = True
    r_title.font.size = Pt(20)
    r_title.font.color.rgb = RGBColor(15, 23, 42)

    doc.add_paragraph()
    _add_styled_table(
        doc,
        ["Group Member Name", "Roll Number", "Section"],
        [
            ["Muhammad Anas", "23F-3094", "SE-B"],
            ["Umar Afzal", "23F-3106", "SE-B"],
            ["Usman Bajwa", "23F-3010", "SE-B"],
        ],
        col_widths=[2.6, 1.8, 1.4],
    )

    _add_styled_table(
        doc,
        ["Project Metadata", "Details"],
        [
            ["Course Instructor", "Mam Kanwal Naz"],
            ["Submission Date", "29-Nov-2026"],
            ["GitHub Repository", "https://github.com/MuhammadAnas4774/Vault-Docs.git"],
            ["Technology Stack", "Python 3.12 (FastAPI, SQLite, PyCA cryptography, argon2-cffi, pyotp) + Web Crypto API"],
        ],
        col_widths=[2.0, 4.4],
    )

    doc.add_page_break()

    # ==================== EXECUTIVE SUMMARY ====================
    _add_heading(doc, "Executive Summary", level=1)
    doc.add_paragraph(
        "Vault-Docs is a defensible, zero-knowledge End-to-End Encrypted (E2EE) Secure Document Management System "
        "engineered for CS3002 (Information Security). Rather than treating confidentiality as a cosmetic UI layer or "
        "allowing a compromised server or curious administrator to inspect confidential files, Vault-Docs performs "
        "key derivation, AES-256-GCM encryption, RSA-OAEP-2048 key wrapping, and ECDSA P-256 digital signing inside the "
        "client browser via the W3C Web Cryptography API (matched identically by Python's PyCA cryptography module for "
        "reproducible verification). The FastAPI backend acts as an authoritative policy enforcement and accountability "
        "plane: verifying Argon2id authentication verifiers, enforcing TOTP 2FA and CSRF tokens, validating UUIDv4 "
        "object identifiers, enforcing server-side RBAC and DAC grants on every request, checking ciphertext hashes and "
        "signatures, and maintaining a SHA-256 hash-chained, externally HMAC-signed, tail-anchored audit trail."
    )

    # ==================== PART 1: SECURITY RESEARCH & DESIGN ====================
    _add_heading(doc, "Part 1: Security Research and Design Analysis", level=1)
    doc.add_paragraph(
        "Before implementation, the team investigated all five security problem areas defined in the project "
        "specification, comparing competing approaches and documenting justifications and limitations."
    )

    part1_sections = [
        (
            "1.1 Data Storage and Confidentiality",
            [
                ("How uploaded documents are stored", "Separated into opaque encrypted blob files (storage/blobs/<blob_id>.bin) containing 12-byte IV || AES-256-GCM ciphertext+tag, detached from SQLite metadata."),
                ("Original vs. protected form", "Protected form strictly (zero plaintext on disk). Both document bytes and sensitive metadata (title, filename, MIME type, notes) are encrypted with AES-256-GCM before leaving the client."),
                ("Where protection takes place", "At the client boundary (Web Crypto API) prior to HTTP upload, eliminating plaintext exposure in server RAM, web logs, reverse proxies, and storage media."),
                ("Database vs. separate storage", "SQLite (data/vaultdocs.db) stores user identities, Argon2id verifiers, public JWKs, encrypted private bundles, wrapped DEKs, ACL grants, and audit logs. Raw ciphertext blobs live under storage/blobs/, and server HMAC/master keys live separately in keys/."),
                ("Impact of storage compromise", "An attacker stealing both SQLite and blob files CANNOT learn document contents, titles, filenames, passwords, KEKs, or DEKs. They CAN still observe structural metadata: user list, sharing relationships (who shared with whom), approximate file sizes, and timestamps."),
            ],
            "Alternatives: (A) Plaintext filesystem storage; (B) Transparent Disk Encryption (TDE); (C) Server-side encryption; (D) Client-side E2EE with separated blob & key directories (Selected). Limitations: Metadata leakage of sharing graphs and approximate file sizes; search over plaintext requires client-side indexing.",
        ),
        (
            "1.2 Cryptographic Protection",
            [
                ("Confidentiality enforcement", "Envelope encryption: every document gets a unique 256-bit random DEK (AES-256-GCM). The DEK is wrapped per authorized recipient using their 2048-bit RSA-OAEP (SHA-256) public key."),
                ("Detecting unauthorized modification", "Three layers: (1) AES-256-GCM 128-bit authentication tag bound via AAD to doc_id:version; (2) SHA-256 hashes of ciphertext and encrypted metadata verified on server before delivery; (3) ECDSA P-256 digital signatures over canonical versioned digests."),
                ("Managing cryptographic material", "Domain-separated PBKDF2-HMAC-SHA256 (310,000 iterations) derives an auth_secret (sent to server) and a 256-bit KEK (retained only on client) that wraps the user's RSA-OAEP and ECDSA private keys inside an AES-256-GCM bundle."),
                ("Compromised or lost credentials/keys", "Compromise: user rotates password (re-wrapping private bundle with new KEK while revoking other sessions), admin suspends account, and owner rotates document DEKs. Loss: TOTP recovery codes restore login, but under strict zero-knowledge E2EE, forgotten passwords without a backed-up key cannot recover old DEKs unless re-shared by collaborators."),
                ("Client vs. server crypto split", "Client: PBKDF2 KDF, AES-256-GCM doc/metadata crypto, RSA-OAEP wrap/unwrap, ECDSA signing. Server: Argon2id password verification, TOTP decryption/verification, SHA-256/ECDSA validation, and HMAC-SHA256 audit chaining."),
            ],
            "Alternatives: (A) Shared symmetric password key; (B) Server-managed KMS; (C) Hybrid Client E2EE Envelope Encryption (Selected). Limitations: WebCrypto key persistence relies on browser runtime integrity against XSS (mitigated with strict CSP and HttpOnly session cookies).",
        ),
        (
            "1.3 Authentication and Authorization",
            [
                ("Verifying user identity", "Two-step prelogin/login with domain-separated auth_secret hashed server-side via Argon2id (t=3, m=64MiB, p=2), deterministic fake prelogin salts to prevent user enumeration, 5-attempt lockout, and optional RFC 6238 TOTP 2FA + 8 single-use recovery codes."),
                ("Distinguishing roles", "System-level RBAC (admin vs user) combined with document-level DAC (owner, editor, viewer) stored in document_keys. Admins govern user accounts and audit logs but hold zero implicit document access."),
                ("Preventing cross-user access", "Non-predictable UUIDv4 identifiers paired with mandatory server-side ACL lookup on every endpoint; unauthorized requests return HTTP 403 and generate DENIED audit entries."),
                ("Per-operation permission checks", "FastAPI dependency _authorize_document() validates active session, CSRF header, UUIDv4 syntax, document existence, non-revoked & non-expired grant, and required role set before any read/download/verify/edit/share/delete."),
                ("Owner revocation", "Owner calls POST /api/documents/{id}/revoke to mark revoked_at immediately and rotate to a fresh DEK for version v+1 wrapped solely for remaining active recipients."),
            ],
            "Alternatives: (A) Pure RBAC; (B) Pure ACL/DAC; (C) Combined RBAC + Document-Level DAC + CSRF-protected Sessions (Selected). Limitations: No attribute-based geo/time device posture policies yet.",
        ),
        (
            "1.4 Secure Document Sharing",
            [
                ("Sharing confidential documents", "Two paths: (1) User-to-user sharing where owner unwraps DEK locally and re-wraps with recipient's RSA-OAEP public key; (2) Expiring, download-capped share links where DEK is wrapped under a 256-bit link_key placed in the URL #fragment."),
                ("Enforcing sharing permissions", "Every API action enforces permission sets: viewer (read/verify), editor (read/verify/update), owner (full + share/revoke/delete). UI button hiding is strictly cosmetic."),
                ("Post-revocation attempts", "Server immediately rejects further metadata/blob requests with HTTP 403 (REVOKED_USER_ATTEMPT logged) and DEK rotation prevents decrypting subsequent versions."),
                ("Risks of shared URLs", "URL leakage in server logs, browser history, or HTTP Referer headers, and unlimited forwarding. Mitigated by placing link_key inside #fragment (never sent over HTTP), storing only SHA-256(token) in DB, enforcing expires_at and max_downloads, and setting Referrer-Policy: no-referrer and Cache-Control: no-store."),
                ("Downloads and temporary copies", "Responses disable HTTP caching (no-store). Decryption happens in browser Blob memory and triggers user download only on demand; residual endpoint plaintext copies remain an inherent physical limitation."),
            ],
            "Alternatives: (A) Emailing plaintext attachments; (B) Server-signed presigned URLs exposing server-readable files; (C) URL-fragment zero-knowledge links + RSA-wrapped ACLs (Selected). Limitations: Endpoint screenshots or pre-revocation local downloads cannot be recalled remotely.",
        ),
        (
            "1.5 Auditing and Accountability",
            [
                ("Recorded activities", "Auth lifecycle (register, login success/fail, lockouts, MFA), document operations (upload, view, download, update, delete, verify), sharing/revocation, access denials, and integrity/tamper alerts—never logging passwords, private keys, tokens, or document contents."),
                ("Protecting audit logs", "Each entry is SHA-256 chained via prev_hash -> entry_hash, authenticated with an external audit_hmac.key stored outside SQLite, and locked against tail truncation via keys/audit_anchor.json and keys/audit_mirror.jsonl."),
                ("Admin investigation scope", "Admins inspect user security status, filter audit trails (SUCCESS/DENIED/ALERT), verify chain integrity, and review automated anomaly alerts."),
                ("Admin access to user documents", "NO. By zero-knowledge design and RBAC separation, administrators cannot automatically read confidential documents—explicitly preventing insider/admin snooping."),
                ("Distinguishing legitimate vs. suspicious activity", "Automated anomaly detector correlates failed login bursts (>=3 in 15 min), multi-document IDOR denial probing (>=2 distinct doc IDs), integrity alerts, and account lockouts."),
            ],
            "Alternatives: (A) Plaintext rotating log files; (B) Mutable DB table only; (C) Hash-chained DB + External HMAC + Tail Anchor (Selected). Limitations: Host OS root compromise affecting both data/ and keys/ simultaneously could forge keys; mitigated in production by shipping logs to an off-host WORM SIEM.",
        ),
    ]

    for sec_title, qa_rows, alt_note in part1_sections:
        _add_heading(doc, sec_title, level=2)
        _add_styled_table(
            doc,
            ["Research Question", "Selected Approach & Security Justification"],
            qa_rows,
            col_widths=[2.1, 4.3],
        )
        p_note = doc.add_paragraph()
        r_b = p_note.add_run("Alternatives & Limitations: ")
        r_b.bold = True
        p_note.add_run(alt_note)

    # ==================== PART 5: TECHNICAL ARCHITECTURE ====================
    doc.add_page_break()
    _add_heading(doc, "Part 2 & 5: Technical Architecture, Threat Model & Storage Design", level=1)

    _add_heading(doc, "2.1 System Architecture & Data Flows", level=2)
    doc.add_paragraph(
        "Vault-Docs divides execution across three explicit trust boundaries: (1) Client Browser running WebCrypto "
        "encryption/signing, (2) FastAPI Security Gateway enforcing Argon2id authentication, MFA, CSRF, RBAC/DAC, "
        "and integrity checks, and (3) Isolated Persistence separating SQLite metadata/ACLs, raw encrypted blobs, "
        "and server HMAC/master secrets."
    )
    _add_figure(doc, DIAGRAMS_DIR / "01_system_architecture.png", "Figure 1: Vault-Docs System Architecture and Trust Boundaries")

    _add_heading(doc, "2.2 Threat Model (STRIDE)", level=2)
    _add_styled_table(
        doc,
        ["STRIDE Category", "Targeted Asset", "Concrete Threat Scenario", "Implemented Mitigation"],
        [
            ["Spoofing", "User Accounts & Sessions", "Credential stuffing, user enumeration, session hijacking", "Prelogin fake salt, Argon2id, 5-try lockout, TOTP 2FA, HttpOnly cookies + CSRF token"],
            ["Tampering", "Stored Blobs & Audit Logs", "Disk ciphertext alteration; SQL UPDATE/DELETE on audit logs", "AES-256-GCM AAD, SHA-256 + ECDSA P-256; SHA-256 hash chain + external HMAC + tail anchor"],
            ["Repudiation", "Security Accountability", "User denies unauthorized access or revocation event", "Immutable-style chained audit entries capturing actor, timestamp, IP, resource, and outcome"],
            ["Info Disclosure", "Confidential Documents & Keys", "DB/blob theft or curious admin reading user files", "Client-side AES-256-GCM + RSA-OAEP DEKs; KEK never leaves client; Admin blocked from docs"],
            ["Denial of Service", "Auth & Share Endpoints", "Upload exhaustion or share-link abuse", "15 MiB upload cap, max_downloads & expiry limits on links, MFA attempt limit (5 tries)"],
            ["Elevation of Privilege", "Admin Console & Doc ACLs", "IDOR UUID swapping; Viewer attempting PUT/DELETE/Share", "Strict UUIDv4 validation + server-side per-request ACL check + anomaly alerts"],
        ],
        col_widths=[1.1, 1.3, 1.9, 2.1],
    )
    _add_figure(doc, DIAGRAMS_DIR / "03_threat_model_dfd.png", "Figure 2: STRIDE Threat Model & Defense-in-Depth Mitigations")

    _add_heading(doc, "2.3 Database and Separated Storage Design", level=2)
    _add_figure(doc, DIAGRAMS_DIR / "04_database_storage_design.png", "Figure 3: Separated Relational Schema, Blob Store, and Key Boundary")
    _add_styled_table(
        doc,
        ["Storage Artifact", "Location", "Contents & Purpose", "Why Stored Here"],
        [
            ["users, sessions, mfa_challenges, recovery_codes", "data/vaultdocs.db", "Argon2id auth hashes, public JWKs, encrypted private bundles, hashed session/MFA tokens", "Indexed relational integrity with zero plaintext passwords or KEKs"],
            ["documents, document_keys, share_links", "data/vaultdocs.db", "UUIDv4 IDs, encrypted metadata, SHA-256 & ECDSA signatures, RSA-wrapped DEKs, ACL grants", "Enables atomic server-side ACL & revocation checks without exposing plaintext"],
            ["audit_logs", "data/vaultdocs.db", "Chained security events with prev_hash, entry_hash, entry_hmac", "Queryable by Security Admin with cryptographic tamper detection"],
            ["<blob_id>.bin", "storage/blobs/", "Raw 12-byte IV || AES-256-GCM ciphertext + 16-byte tag", "Decouples opaque ciphertext from user/filename metadata in DB"],
            ["audit_hmac.key, server_master.key, audit_anchor.json", "keys/", "HMAC key, TOTP encryption key, and latest chain tail anchor", "Independent trust boundary so SQLite tampering alone cannot forge HMACs or truncate tail"],
        ],
        col_widths=[1.5, 1.2, 2.0, 1.7],
    )

    _add_heading(doc, "2.4 Cryptographic Design, Key Lifecycle & Access-Control Matrix", level=2)
    _add_figure(doc, DIAGRAMS_DIR / "02_cryptographic_lifecycle.png", "Figure 4: Domain-Separated KDF, Envelope Encryption, and DEK Rotation Lifecycle")
    _add_styled_table(
        doc,
        ["Operation", "Admin", "Owner", "Editor", "Viewer"],
        [
            ["Upload / Encrypt New Document", "Yes (own)", "Yes", "Yes (own)", "Yes (own)"],
            ["Decrypt / Download / Verify Integrity", "No (unless shared)", "Yes", "Yes", "Yes"],
            ["Update Content (New Signed Version)", "No", "Yes", "Yes", "No (HTTP 403)"],
            ["Share / Revoke / Create Share Link / Delete", "No", "Yes", "No (HTTP 403)", "No (HTTP 403)"],
            ["Inspect Audit Logs / Verify Chain / Suspend Users", "Yes", "No (HTTP 403)", "No (HTTP 403)", "No (HTTP 403)"],
        ],
        col_widths=[2.4, 1.0, 1.0, 1.0, 1.0],
    )

    # ==================== PART 2 UI WALKTHROUGH ====================
    doc.add_page_break()
    _add_heading(doc, "Part 3: Working Prototype Walkthrough (Live Browser Screenshots)", level=1)
    doc.add_paragraph(
        "The following screenshots were captured directly from headless Google Chrome exercising the live FastAPI "
        "server and browser Web Crypto API implementation."
    )
    _add_figure(doc, SCREENSHOTS_DIR / "01_login_page.png", "Figure 5: Authentication Screen & Cryptographic Architecture Summary", 5.8)
    _add_figure(doc, SCREENSHOTS_DIR / "02_owner_vault_dashboard.png", "Figure 6: Owner Document Vault with Client-Side Unlocked E2EE Keys", 5.8)
    _add_figure(doc, SCREENSHOTS_DIR / "03_document_inspector_decrypted.png", "Figure 7: Decrypted Document Viewer Showing AES-GCM & ECDSA P-256 Proof", 5.6)
    _add_figure(doc, SCREENSHOTS_DIR / "04_share_and_revocation_modal.png", "Figure 8: Controlled Sharing, DEK-Rotating Revocation, and Expiring Link Generation", 5.6)
    _add_figure(doc, SCREENSHOTS_DIR / "05_share_link_viewer.png", "Figure 9: Incognito Share-Link Decryption Using Client-Only #key URL Fragment", 5.6)

    # ==================== PART 3: SECURITY TESTING REPORT ====================
    doc.add_page_break()
    _add_heading(doc, "Part 4: Security Testing & Adversarial Demonstration Report", level=1)
    doc.add_paragraph(
        "All 14 automated security tests (unit controls + all 7 mandatory adversarial scenarios) passed under pytest "
        "against isolated environments. Each scenario below includes observed execution results and limitations."
    )

    for item in evidence:
        _add_heading(doc, f"Scenario {item['scenario']}", level=2)
        _add_styled_table(
            doc,
            ["Field", "Observed Detail"],
            [
                ["Threat & Asset Targeted", item["threat_asset"]],
                ["Controlled Test Steps", "\n".join(f"• {s}" for s in item["steps"])],
                ["Expected Behavior", item["expected"]],
                ["Actual Observed Behavior", item["actual"]],
                ["Captured Evidence", item["evidence"]],
                ["Discovered Limitation & Mitigation", item["limitation"]],
            ],
            col_widths=[1.9, 4.5],
        )

    _add_figure(doc, SCREENSHOTS_DIR / "06_admin_console_audit_verified.png", "Figure 10: Admin Security Console Verifying Intact Hash Chain & External HMAC", 3.5)
    _add_figure(doc, SCREENSHOTS_DIR / "07_audit_tampering_detected.png", "Figure 11: Real-Time Detection of Unauthorized SQLite Audit Log Modification", 5.8)

    # ==================== PART 4: DESIGN DECISION RECORDS ====================
    doc.add_page_break()
    _add_heading(doc, "Part 5: Design Decision Records (DDR-01 to DDR-05)", level=1)
    ddrs = [
        (
            "DDR-01: Document Storage and Protection",
            "How should uploaded confidential documents and their metadata be stored to minimize blast radius during storage or DB compromise?",
            "1) Plaintext filesystem + DB paths; 2) OS full-disk encryption; 3) Server-side AES encryption; 4) Detached opaque ciphertext blobs in storage/blobs/ paired with encrypted metadata in SQLite.",
            "Selected Option 4: Client-encrypted AES-256-GCM blobs (<blob_id>.bin) separated from SQLite metadata. Even full storage + DB exfiltration reveals zero document text, titles, or filenames.",
            "Defense-in-Depth, Separation of Duties, Data-at-Rest Confidentiality, Metadata Minimization.",
            "Structural metadata (user IDs, sharing relationships, approximate ciphertext byte lengths, timestamps) remains visible in SQLite. Could be hardened further via fixed-block size padding.",
        ),
        (
            "DDR-02: Cryptographic Approach and Key Management",
            "How should encryption keys, signing keys, and user credentials be derived, stored, and split between browser and server?",
            "1) Server-managed master KMS key; 2) Single password directly sent to server; 3) Domain-separated client PBKDF2 (auth_secret vs client-only KEK) + Per-Doc AES-256-GCM DEK + RSA-OAEP-2048 wrapping + ECDSA P-256 signatures.",
            "Selected Option 3: Server never sees raw passphrases, KEKs, or plaintext DEKs; password rotation re-wraps private key bundles seamlessly without touching document ciphertexts.",
            "Zero-Knowledge Encryption, Envelope Encryption, Domain Separation, Authenticated Encryption (AEAD), Non-Repudiation.",
            "Password loss without an active backup key means encrypted private keys cannot be recovered by an administrator—an intentional security vs. usability trade-off.",
        ),
        (
            "DDR-03: Authentication and Access-Control Model",
            "How should Vault-Docs authenticate users, prevent privilege escalation or IDOR, and separate Admin governance from user confidentiality?",
            "1) Simple password + JWT with role string; 2) Pure RBAC; 3) Argon2id + TOTP 2FA + HttpOnly CSRF-bound sessions + Combined RBAC (admin/user) and per-document DAC (owner/editor/viewer).",
            "Selected Option 3: Enforces strict server-side ACL lookups on UUIDv4 doc IDs for every operation while preventing Admins from automatically reading user documents.",
            "Principle of Least Privilege, Complete Mediation, Multi-Factor Authentication, CSRF Defense, IDOR Prevention.",
            "Relies on user session revocation and lacks enterprise SSO/WebAuthn hardware tokens in the current prototype.",
        ),
        (
            "DDR-04: Document Sharing and Permission Revocation",
            "How should owners share confidential documents with collaborators or external recipients while supporting immediate revocation?",
            "1) Static unauthenticated download URLs; 2) Server-decrypted temporary files; 3) RSA-OAEP DEK re-wrapping for user grants + #fragment link_key URLs + server revocation with client DEK rotation.",
            "Selected Option 3: Zero-knowledge link keys never cross the wire in HTTP requests; server enforces expiry and max_downloads; revoking a user denies API access immediately and rotates DEK for version v+1.",
            "Forward Secrecy on Revocation, Capability-Based Security, Referrer Leakage Prevention, Complete Mediation.",
            "Plaintext downloaded or screenshotted by a recipient before revocation cannot be cryptographically clawed back without endpoint DRM.",
        ),
        (
            "DDR-05: Audit Logging and Protection of Audit Records",
            "How should security-relevant events be recorded and protected from insider or attacker tampering without leaking sensitive secrets?",
            "1) Unprotected text file logs; 2) Plain SQLite table; 3) Sanitized SQLite audit_logs with SHA-256 hash chaining + external HMAC-SHA256 key + external tail anchor/mirror.",
            "Selected Option 3: Detects field modification, row insertion, mid-chain deletion, and tail truncation while strictly redacting credentials, keys, and document plaintext.",
            "Non-Repudiation, Tamper-Evident Chaining, External Key Separation, Anomaly Detection.",
            "Co-located host root compromise could still compromise keys/; production deployment should ship mirror events to an off-host append-only WORM SIEM.",
        ),
    ]
    for title, prob, alt, sel, concepts, lim in ddrs:
        _add_heading(doc, title, level=2)
        _add_styled_table(
            doc,
            ["DDR Dimension", "Analysis"],
            [
                ["1. Problem Addressed", prob],
                ["2. Alternatives Considered", alt],
                ["3. Selected Approach & Justification", sel],
                ["4. Supporting InfoSec Concepts", concepts],
                ["5. Limitations, Risks & Trade-offs", lim],
            ],
            col_widths=[1.9, 4.5],
        )

    # ==================== REFERENCES ====================
    _add_heading(doc, "References & Library Attributions", level=1)
    refs = [
        "1. NIST SP 800-38D — Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM).",
        "2. NIST SP 800-132 — Recommendation for Password-Based Key Derivation (PBKDF2).",
        "3. RFC 6238 — TOTP: Time-Based One-Time Password Algorithm (implemented via pyotp).",
        "4. OWASP Password Storage, Session Management, and Logging Cheat Sheets.",
        "5. W3C Web Cryptography API Specification (SubtleCrypto).",
        "6. PyCA cryptography (v50.0.0), argon2-cffi (v25.1.0), FastAPI (v0.165.0), and pytest (v9.2.0).",
    ]
    for ref in refs:
        doc.add_paragraph(ref)

    doc.save(out_path)


def build_pptx(evidence: list[dict]) -> None:
    build_pptx_to(evidence, str(PPTX_OUT))


def build_pptx_to(evidence: list[dict], out_path: str) -> None:
    from pptx.enum.shapes import MSO_SHAPE

    prs = Presentation()
    prs.slide_width = PptxInches(13.333)
    prs.slide_height = PptxInches(7.5)
    blank_layout = prs.slide_layouts[6]

    # Cohesive warm-light editorial security palette (high craft, zero neon slop)
    BG = PptxRGB(244, 246, 251)          # Soft cool alabaster canvas
    CARD = PptxRGB(255, 255, 255)        # Crisp white card
    BORDER = PptxRGB(203, 213, 225)      # Subtle slate border
    INDIGO = PptxRGB(30, 58, 138)        # Deep royal indigo primary
    COBALT = PptxRGB(37, 99, 235)        # Bright cobalt accent
    INDIGO_SOFT = PptxRGB(239, 246, 255) # Soft blue tint
    EMERALD = PptxRGB(4, 120, 87)        # Deep emerald
    EMERALD_BG = PptxRGB(236, 253, 245)  # Mint tint
    AMBER = PptxRGB(180, 83, 9)          # Rich amber
    AMBER_BG = PptxRGB(255, 251, 235)    # Warm amber tint
    ROSE = PptxRGB(159, 18, 57)          # Deep rose
    ROSE_BG = PptxRGB(255, 241, 242)     # Soft rose tint
    TEXT = PptxRGB(30, 41, 59)           # Slate 800
    MUTED = PptxRGB(100, 116, 139)       # Slate 500
    WHITE = PptxRGB(255, 255, 255)

    def _add_rect(slide, x, y, w, h, fill, border=None, shape=MSO_SHAPE.ROUNDED_RECTANGLE, radius=0.04):
        s = slide.shapes.add_shape(shape, PptxInches(x), PptxInches(y), PptxInches(w), PptxInches(h))
        if shape == MSO_SHAPE.ROUNDED_RECTANGLE and s.adjustments:
            s.adjustments[0] = radius
        s.fill.solid()
        s.fill.fore_color.rgb = fill
        if border:
            s.line.color.rgb = border
            s.line.width = PptxPt(1)
        else:
            s.line.fill.background()
        return s

    def _add_badge(slide, x, y, w, h, text, fill, fg):
        b = _add_rect(slide, x, y, w, h, fill, shape=MSO_SHAPE.ROUNDED_RECTANGLE, radius=0.45)
        tf = b.text_frame
        tf.word_wrap = False
        tf.vertical_anchor = MSO_ANCHOR.MIDDLE
        tf.margin_left = tf.margin_right = PptxInches(0.06)
        tf.margin_top = tf.margin_bottom = PptxInches(0.02)
        p = tf.paragraphs[0]
        p.text = text
        p.alignment = PP_ALIGN.CENTER
        p.font.size = PptxPt(10)
        p.font.bold = True
        p.font.color.rgb = fg
        return b

    def new_slide(title: str, subtitle: str, section_tag: str, page_num: int):
        slide = prs.slides.add_slide(blank_layout)
        bg = slide.background.fill
        bg.solid()
        bg.fore_color.rgb = BG

        # Crisp top header band
        _add_rect(slide, 0, 0, 13.333, 1.12, CARD, shape=MSO_SHAPE.RECTANGLE)
        _add_rect(slide, 0, 0, 13.333, 0.06, INDIGO, shape=MSO_SHAPE.RECTANGLE)
        _add_rect(slide, 0, 1.11, 13.333, 0.015, BORDER, shape=MSO_SHAPE.RECTANGLE)

        _add_badge(slide, 0.55, 0.23, 1.7, 0.28, section_tag.upper(), INDIGO_SOFT, INDIGO)

        tb = slide.shapes.add_textbox(PptxInches(2.4), PptxInches(0.18), PptxInches(10.3), PptxInches(0.85))
        tf = tb.text_frame
        tf.word_wrap = True
        tf.margin_top = tf.margin_bottom = PptxInches(0)
        p = tf.paragraphs[0]
        p.text = title
        p.font.size = PptxPt(21)
        p.font.bold = True
        p.font.color.rgb = INDIGO
        p2 = tf.add_paragraph()
        p2.text = subtitle
        p2.font.size = PptxPt(11.5)
        p2.font.color.rgb = MUTED

        # Subtle footer bar
        ft_l = slide.shapes.add_textbox(PptxInches(0.55), PptxInches(7.08), PptxInches(8.5), PptxInches(0.28))
        pl = ft_l.text_frame.paragraphs[0]
        pl.text = "Vault-Docs  |  CS3002 Information Security  |  FAST-NUCES Chiniot–Faisalabad"
        pl.font.size = PptxPt(9.5)
        pl.font.color.rgb = MUTED

        ft_r = slide.shapes.add_textbox(PptxInches(11.7), PptxInches(7.08), PptxInches(1.1), PptxInches(0.28))
        pr = ft_r.text_frame.paragraphs[0]
        pr.text = f"Slide {page_num} / 11"
        pr.alignment = PP_ALIGN.RIGHT
        pr.font.size = PptxPt(9.5)
        pr.font.bold = True
        pr.font.color.rgb = INDIGO
        return slide

    def add_card(slide, x, y, w, h, heading, bullets, accent_color=INDIGO, fill=CARD, badge_text=None):
        card = _add_rect(slide, x, y, w, h, fill, border=BORDER, radius=0.03)
        # Left colored accent stripe
        _add_rect(slide, x, y + 0.12, 0.07, h - 0.24, accent_color, shape=MSO_SHAPE.ROUNDED_RECTANGLE, radius=0.5)
        top_offset = 0.18
        if badge_text:
            _add_badge(slide, x + 0.22, y + 0.16, 1.55, 0.26, badge_text, INDIGO_SOFT, accent_color)
            top_offset = 0.48

        tb = slide.shapes.add_textbox(PptxInches(x + 0.2), PptxInches(y + top_offset), PptxInches(w - 0.34), PptxInches(h - top_offset - 0.14))
        tf = tb.text_frame
        tf.word_wrap = True
        tf.vertical_anchor = MSO_ANCHOR.TOP
        p0 = tf.paragraphs[0]
        p0.text = heading
        p0.font.size = PptxPt(14.5)
        p0.font.bold = True
        p0.font.color.rgb = accent_color
        for b in bullets:
            p = tf.add_paragraph()
            p.text = f"•  {b}"
            p.font.size = PptxPt(12)
            p.font.color.rgb = TEXT
            p.space_before = PptxPt(6)
        return card

    # ==================== SLIDE 1: SPLIT HERO COVER ====================
    s1 = prs.slides.add_slide(blank_layout)
    s1.background.fill.solid()
    s1.background.fill.fore_color.rgb = CARD
    # Right royal indigo panel
    _add_rect(s1, 8.2, 0, 5.133, 7.5, INDIGO, shape=MSO_SHAPE.RECTANGLE)
    _add_rect(s1, 8.2, 0, 0.08, 7.5, COBALT, shape=MSO_SHAPE.RECTANGLE)

    _add_badge(s1, 0.85, 1.05, 3.3, 0.34, "CS3002 • INFORMATION SECURITY", INDIGO_SOFT, INDIGO)
    tb1 = s1.shapes.add_textbox(PptxInches(0.85), PptxInches(1.65), PptxInches(6.9), PptxInches(3.2))
    tf1 = tb1.text_frame
    tf1.word_wrap = True
    p_title = tf1.paragraphs[0]
    p_title.text = "Vault-Docs"
    p_title.font.size = PptxPt(44)
    p_title.font.bold = True
    p_title.font.color.rgb = INDIGO
    p_sub = tf1.add_paragraph()
    p_sub.text = "Zero-Knowledge Secure Document Management System"
    p_sub.font.size = PptxPt(21)
    p_sub.font.bold = True
    p_sub.font.color.rgb = COBALT
    p_sub.space_before = PptxPt(6)
    p_desc = tf1.add_paragraph()
    p_desc.text = (
        "\nClient-side AES-256-GCM encryption, domain-separated key derivation, "
        "server-enforced RBAC + DAC, and tamper-evident HMAC-chained auditing."
    )
    p_desc.font.size = PptxPt(13.5)
    p_desc.font.color.rgb = MUTED
    p_desc.space_before = PptxPt(10)

    # Team & Instructor metadata strip
    meta_box = _add_rect(s1, 0.85, 4.95, 6.8, 1.75, BG, border=BORDER, radius=0.04)
    mtf = meta_box.text_frame
    mtf.word_wrap = True
    mtf.vertical_anchor = MSO_ANCHOR.MIDDLE
    mtf.margin_left = PptxInches(0.22)
    mp0 = mtf.paragraphs[0]
    mp0.text = "FAST-NUCES Chiniot–Faisalabad  •  Section SE-B  •  Instructor: Mam Kanwal Naz"
    mp0.font.size = PptxPt(11.5)
    mp0.font.bold = True
    mp0.font.color.rgb = INDIGO
    mp1 = mtf.add_paragraph()
    mp1.text = "Muhammad Anas (23F-3094)   |   Umar Afzal (23F-3106)   |   Usman Bajwa (23F-3010)"
    mp1.font.size = PptxPt(12)
    mp1.font.color.rgb = TEXT
    mp1.space_before = PptxPt(6)
    mp2 = mtf.add_paragraph()
    mp2.text = "GitHub: https://github.com/MuhammadAnas4774/Vault-Docs.git   •   29-Nov-2026"
    mp2.font.size = PptxPt(10.5)
    mp2.font.color.rgb = MUTED
    mp2.space_before = PptxPt(6)

    # Right panel visual highlight cards
    highlights = [
        ("AES-256-GCM + RSA-2048", "Client-side E2EE content & metadata protection"),
        ("Argon2id + TOTP 2FA", "Domain-split auth with single-use recovery codes"),
        ("ECDSA P-256 Integrity", "Signed versioned digests verified on every access"),
        ("SHA-256 + HMAC Chain", "External anchor catches edits & tail truncation"),
        ("14 / 14 Security Tests", "All 7 adversarial Part 3 scenarios automated"),
    ]
    for idx, (ht, hb) in enumerate(highlights):
        hy = 1.05 + idx * 1.15
        hc = _add_rect(s1, 8.65, hy, 4.25, 0.94, PptxRGB(37, 68, 158), border=PptxRGB(96, 165, 250), radius=0.06)
        htf = hc.text_frame
        htf.word_wrap = True
        htf.vertical_anchor = MSO_ANCHOR.MIDDLE
        htf.margin_left = PptxInches(0.18)
        hp0 = htf.paragraphs[0]
        hp0.text = ht
        hp0.font.size = PptxPt(13)
        hp0.font.bold = True
        hp0.font.color.rgb = WHITE
        hp1 = htf.add_paragraph()
        hp1.text = hb
        hp1.font.size = PptxPt(10.5)
        hp1.font.color.rgb = PptxRGB(219, 234, 254)

    # ==================== SLIDE 2: 3 PILLARS + OBJECTIVE ====================
    s2 = new_slide("Project Objective & Core Security Pillars", "Building a defensible architecture with clear trust boundaries", "Overview", 2)
    banner = _add_rect(s2, 0.55, 1.38, 12.23, 0.62, INDIGO_SOFT, border=PptxRGB(147, 197, 253), radius=0.08)
    btf = banner.text_frame
    btf.vertical_anchor = MSO_ANCHOR.MIDDLE
    bp = btf.paragraphs[0]
    bp.text = "Design Principle:  \"The objective is not to build the largest system. It is to build a defensible one.\""
    bp.alignment = PP_ALIGN.CENTER
    bp.font.size = PptxPt(13.5)
    bp.font.bold = True
    bp.font.color.rgb = INDIGO

    pillars = [
        ("01 • Confidentiality", "Zero-Knowledge Client E2EE", EMERALD, EMERALD_BG, [
            "Documents & metadata encrypted inside browser via Web Crypto API.",
            "PBKDF2 (310k iter) separates auth_secret from client-only KEK.",
            "Detached storage/blobs/*.bin files hold zero filenames or keys.",
            "Admins govern the system without reading user files.",
        ]),
        ("02 • Access Control", "Complete Server Mediation", COBALT, INDIGO_SOFT, [
            "Argon2id auth + 5-try lockout + TOTP 2FA & recovery codes.",
            "Combined RBAC (admin/user) + document DAC (owner/editor/viewer).",
            "UUIDv4 IDs + per-request server ACL check stop IDOR & misuse.",
            "HttpOnly cookies + X-CSRF-Token on all state-changing routes.",
        ]),
        ("03 • Integrity & Audit", "Tamper-Evident Accountability", AMBER, AMBER_BG, [
            "AES-256-GCM AAD + SHA-256 + ECDSA P-256 signatures per version.",
            "Audit logs SHA-256 hash-chained & signed with external HMAC key.",
            "External audit_anchor.json detects edits, gaps & tail truncation.",
            "Anomaly detector flags brute-force & multi-doc IDOR probing.",
        ]),
    ]
    for idx, (tag, head, col, tint, items) in enumerate(pillars):
        px = 0.55 + idx * 4.18
        add_card(s2, px, 2.22, 3.9, 4.65, head, items, accent_color=col, fill=CARD, badge_text=tag)

    # ==================== SLIDE 3: ARCHITECTURE DIAGRAM + BOUNDARIES ====================
    s3 = new_slide("System Architecture & Trust Boundaries", "Three isolated execution and persistence zones", "Part 5.1", 3)
    _add_rect(s3, 0.55, 1.38, 8.8, 5.48, CARD, border=BORDER, radius=0.02)
    s3.shapes.add_picture(str(DIAGRAMS_DIR / "01_system_architecture.png"), PptxInches(0.68), PptxInches(1.48), width=PptxInches(8.54))
    add_card(s3, 9.55, 1.38, 3.23, 1.7, "T1: Client Browser", [
        "Runs Web Crypto API ops.",
        "Plaintext & KEK stay here.",
    ], accent_color=EMERALD)
    add_card(s3, 9.55, 3.26, 3.23, 1.7, "T2: FastAPI Gateway", [
        "Enforces Argon2id, MFA, CSRF.",
        "Per-request ACL & sig check.",
    ], accent_color=COBALT)
    add_card(s3, 9.55, 5.14, 3.23, 1.72, "T3: Isolated Storage", [
        "SQLite DB vs opaque blobs.",
        "External keys/ boundary.",
    ], accent_color=INDIGO)

    # ==================== SLIDE 4: CRYPTO LIFECYCLE + SPEC BAR ====================
    s4 = new_slide("Cryptographic Design & Key Lifecycle", "Industry-standard primitives with zero custom cryptographic algorithms", "Part 5.4", 4)
    _add_rect(s4, 0.85, 1.35, 11.63, 4.58, CARD, border=BORDER, radius=0.02)
    s4.shapes.add_picture(str(DIAGRAMS_DIR / "02_cryptographic_lifecycle.png"), PptxInches(2.35), PptxInches(1.42), width=PptxInches(7.7))
    specs = [
        ("KDF & Auth", "PBKDF2 310k + Argon2id", INDIGO),
        ("Content AEAD", "AES-256-GCM (doc_id:ver AAD)", EMERALD),
        ("Key Wrapping", "RSA-OAEP-2048 (SHA-256)", COBALT),
        ("Signatures", "ECDSA P-256 + SHA-256", AMBER),
    ]
    for idx, (st, sb, sc) in enumerate(specs):
        sx = 0.85 + idx * 2.96
        box = _add_rect(s4, sx, 6.08, 2.78, 0.82, CARD, border=BORDER, radius=0.06)
        _add_rect(s4, sx, 6.08, 2.78, 0.06, sc, shape=MSO_SHAPE.RECTANGLE)
        stf = box.text_frame
        stf.vertical_anchor = MSO_ANCHOR.MIDDLE
        sp0 = stf.paragraphs[0]
        sp0.text = st
        sp0.alignment = PP_ALIGN.CENTER
        sp0.font.size = PptxPt(10.5)
        sp0.font.bold = True
        sp0.font.color.rgb = sc
        sp1 = stf.add_paragraph()
        sp1.text = sb
        sp1.alignment = PP_ALIGN.CENTER
        sp1.font.size = PptxPt(11)
        sp1.font.color.rgb = TEXT

    # ==================== SLIDE 5: THREAT MODEL ====================
    s5 = new_slide("STRIDE Threat Model & Defense-in-Depth", "Targeted assets, attacker vectors, and layered mitigations", "Part 5.2", 5)
    _add_rect(s5, 0.55, 1.38, 8.65, 5.48, CARD, border=BORDER, radius=0.02)
    s5.shapes.add_picture(str(DIAGRAMS_DIR / "03_threat_model_dfd.png"), PptxInches(0.68), PptxInches(1.48), width=PptxInches(8.4))
    stride_items = [
        ("S — Spoofing", "Fake prelogin salt, Argon2id, lockout, 2FA", COBALT),
        ("T — Tampering", "AES-GCM AAD, ECDSA, HMAC audit chain", EMERALD),
        ("R — Repudiation", "Chained actor/IP/timestamp audit logs", INDIGO),
        ("I — Disclosure", "Zero-knowledge E2EE & Admin doc block", EMERALD),
        ("D — DoS / Abuse", "15 MiB limit, share caps, MFA try limit", AMBER),
        ("E — Elevation", "UUIDv4 + server ACLs + IDOR alerts", ROSE),
    ]
    for idx, (st, sd, sc) in enumerate(stride_items):
        sy = 1.38 + idx * 0.93
        sb = _add_rect(s5, 9.4, sy, 3.38, 0.82, CARD, border=BORDER, radius=0.05)
        _add_rect(s5, 9.4, sy + 0.1, 0.07, 0.62, sc, shape=MSO_SHAPE.ROUNDED_RECTANGLE, radius=0.5)
        tf = sb.text_frame
        tf.word_wrap = True
        tf.vertical_anchor = MSO_ANCHOR.MIDDLE
        tf.margin_left = PptxInches(0.18)
        p0 = tf.paragraphs[0]
        p0.text = st
        p0.font.size = PptxPt(11.5)
        p0.font.bold = True
        p0.font.color.rgb = sc
        p1 = tf.add_paragraph()
        p1.text = sd
        p1.font.size = PptxPt(10)
        p1.font.color.rgb = TEXT

    # ==================== SLIDE 6: ACCESS CONTROL MATRIX + SHARING ====================
    s6 = new_slide("Access Control, Controlled Sharing & Revocation", "RBAC + Document-Level DAC enforced server-side on every request", "Part 5.5", 6)

    # Native PowerPoint table on left
    tbl_shape = s6.shapes.add_table(6, 5, PptxInches(0.55), PptxInches(1.45), PptxInches(6.45), PptxInches(3.6))
    tbl = tbl_shape.table
    headers = ["Operation", "Admin", "Owner", "Editor", "Viewer"]
    matrix = [
        ["Upload New Doc", "Own", "Yes", "Own", "Own"],
        ["Read / Verify", "No*", "Yes", "Yes", "Yes"],
        ["Update Version", "No", "Yes", "Yes", "403"],
        ["Share / Revoke / Del", "No", "Yes", "403", "403"],
        ["Audit & User Gov", "Yes", "403", "403", "403"],
    ]
    col_ws = [2.45, 1.0, 1.0, 1.0, 1.0]
    for ci, w in enumerate(col_ws):
        tbl.columns[ci].width = PptxInches(w)
        cell = tbl.cell(0, ci)
        cell.fill.solid()
        cell.fill.fore_color.rgb = INDIGO
        p = cell.text_frame.paragraphs[0]
        p.text = headers[ci]
        p.font.size = PptxPt(11.5)
        p.font.bold = True
        p.font.color.rgb = WHITE
    for ri, row in enumerate(matrix):
        for ci, val in enumerate(row):
            cell = tbl.cell(ri + 1, ci)
            cell.fill.solid()
            cell.fill.fore_color.rgb = CARD if ri % 2 == 0 else BG
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            p = cell.text_frame.paragraphs[0]
            p.text = val
            p.font.size = PptxPt(11)
            p.font.color.rgb = ROSE if val == "403" else (EMERALD if val == "Yes" else TEXT)
            if val in ("403", "Yes"):
                p.font.bold = True

    add_card(s6, 0.55, 5.25, 6.45, 1.6, "Least-Privilege Admin Guarantee (*)", [
        "Admins hold zero implicit DEKs; probing user docs returns HTTP 403 and logs denial.",
        "CSRF token header + HttpOnly SameSite session validated on every state change.",
    ], accent_color=INDIGO, fill=INDIGO_SOFT)

    add_card(s6, 7.25, 1.45, 5.53, 1.65, "User-to-User Sharing (DAC)", [
        "Owner unwraps DEK locally & re-wraps with recipient RSA-OAEP public key.",
        "Supports viewer/editor roles and optional timestamp expiry.",
    ], accent_color=COBALT)
    add_card(s6, 7.25, 3.28, 5.53, 1.7, "Expiring #fragment Share Links", [
        "256-bit link_key lives in URL #fragment (never sent to server).",
        "Server stores SHA-256(token) and enforces expiry & max_downloads.",
    ], accent_color=EMERALD)
    add_card(s6, 7.25, 5.15, 5.53, 1.7, "Revocation + DEK Rotation", [
        "Immediate server grant revocation blocks API access (HTTP 403).",
        "Owner rotates DEK to v(n+1) so revoked user's old DEK fails AES-GCM.",
    ], accent_color=AMBER, fill=AMBER_BG)

    # ==================== SLIDE 7: DATABASE & STORAGE SEPARATION ====================
    s7 = new_slide("Database Separation & Audit Protection", "Isolating metadata, encrypted blobs, and server HMAC keys", "Part 5.3", 7)
    _add_rect(s7, 0.55, 1.38, 8.65, 5.48, CARD, border=BORDER, radius=0.02)
    s7.shapes.add_picture(str(DIAGRAMS_DIR / "04_database_storage_design.png"), PptxInches(0.68), PptxInches(1.52), width=PptxInches(8.4))
    add_card(s7, 9.4, 1.38, 3.38, 1.7, "data/vaultdocs.db", [
        "Argon2id hashes & JWKs.",
        "ACLs, wrapped DEKs & logs.",
    ], accent_color=COBALT)
    add_card(s7, 9.4, 3.26, 3.38, 1.7, "storage/blobs/*.bin", [
        "Opaque AES-GCM ciphertext.",
        "Detached from filenames.",
    ], accent_color=INDIGO)
    add_card(s7, 9.4, 5.14, 3.38, 1.72, "keys/ Boundary", [
        "External audit_hmac.key.",
        "audit_anchor catches wiping.",
    ], accent_color=AMBER, fill=AMBER_BG)

    # ==================== SLIDE 8: LIVE PROTOTYPE 3-STEP FLOW ====================
    s8 = new_slide("Live Prototype Walkthrough (Minimalist WebCrypto UI)", "End-to-end verified in Google Chrome with Web Crypto API", "Part 2", 8)
    flow = [
        ("1. Key-Derived Sign-In", "01_login_page.png", "PBKDF2 splits password into auth_secret & local KEK.", INDIGO),
        ("2. Encrypted Vault", "02_owner_vault_dashboard.png", "Titles & files decrypted only in client browser memory.", COBALT),
        ("3. Verified Inspection", "03_document_inspector_decrypted.png", "AES-256-GCM tag & ECDSA P-256 signature proven valid.", EMERALD),
    ]
    for idx, (ftitle, fname, fcap, fcol) in enumerate(flow):
        fx = 0.55 + idx * 4.18
        _add_rect(s8, fx, 1.4, 3.9, 5.45, CARD, border=BORDER, radius=0.03)
        _add_badge(s8, fx + 0.18, 1.56, 2.35, 0.28, ftitle, INDIGO_SOFT, fcol)
        s8.shapes.add_picture(str(SCREENSHOTS_DIR / fname), PptxInches(fx + 0.16), PptxInches(1.98), width=PptxInches(3.58))
        cap_tb = s8.shapes.add_textbox(PptxInches(fx + 0.18), PptxInches(5.85), PptxInches(3.54), PptxInches(0.85))
        ctf = cap_tb.text_frame
        ctf.word_wrap = True
        cp = ctf.paragraphs[0]
        cp.text = fcap
        cp.font.size = PptxPt(11)
        cp.font.color.rgb = TEXT

    # ==================== SLIDE 9: ADVERSARIAL RESULTS 1-4 ====================
    s9 = new_slide("Adversarial Security Testing (Scenarios 1–4)", "Controlled attacks executed via pytest & verified against audit logs", "Part 3", 9)
    s9_cards = [
        (0.55, 1.4, evidence[0], "PASS • HTTP 403", EMERALD),
        (6.8, 1.4, evidence[1], "PASS • IDOR ALERT", COBALT),
        (0.55, 4.25, evidence[2], "PASS • InvalidTag", INDIGO),
        (6.8, 4.25, evidence[3], "PASS • HTTP 409", ROSE),
    ]
    for cx, cy, ev, badge, col in s9_cards:
        add_card(
            s9, cx, cy, 5.98, 2.6,
            ev["scenario"],
            [
                f"Target: {ev['threat_asset']}",
                f"Observed: {ev['actual']}",
                f"Limitation: {ev['limitation']}",
            ],
            accent_color=col,
            badge_text=badge,
        )

    # ==================== SLIDE 10: ADVERSARIAL RESULTS 5-7 ====================
    s10 = new_slide("Adversarial Security Testing (Scenarios 5–7)", "Privilege boundaries, key rotation on revocation & audit tamper detection", "Part 3", 10)
    add_card(s10, 0.55, 1.4, 5.9, 1.7, evidence[4]["scenario"], [evidence[4]["actual"]], accent_color=COBALT, badge_text="PASS • 403x4")
    add_card(s10, 0.55, 3.28, 5.9, 1.75, evidence[5]["scenario"], [evidence[5]["actual"]], accent_color=AMBER, badge_text="PASS • DEK v2")
    add_card(s10, 0.55, 5.2, 5.9, 1.72, evidence[6]["scenario"], [evidence[6]["actual"]], accent_color=ROSE, badge_text="PASS • TAMPER CAUGHT")

    _add_rect(s10, 6.65, 1.4, 6.13, 5.52, CARD, border=BORDER, radius=0.03)
    _add_badge(s10, 6.85, 1.56, 3.2, 0.28, "LIVE CHROME TAMPER DETECTION", ROSE_BG, ROSE)
    s10.shapes.add_picture(str(SCREENSHOTS_DIR / "07_audit_tampering_detected.png"), PptxInches(6.82), PptxInches(1.96), width=PptxInches(5.78))

    # ==================== SLIDE 11: LIMITATIONS & DEMO FLOW ====================
    s11 = new_slide("Honest Limitations, Mitigations & Live Demo Flow", "Transparent risk analysis and viva walkthrough sequence", "Part 4 & Demo", 11)
    add_card(s11, 0.55, 1.45, 6.0, 5.38, "Discovered Limitations & Future Hardening", [
        "Pre-revocation downloads: Plaintext saved before revocation stays on endpoint -> add dynamic watermarking / DRM.",
        "Metadata graph leakage: DB reveals who shared with whom & approximate size -> pad ciphertext blocks & seal sender IDs.",
        "Password loss trade-off: Strict zero-knowledge prevents admin decryption -> offer printable Personal Recovery Key backup.",
        "Co-located host root compromise: Root attacker could access both DB and keys/ -> stream mirror log to off-host WORM SIEM.",
    ], accent_color=AMBER, fill=CARD, badge_text="TRADE-OFFS")

    demo_steps = [
        ("1", "Owner Vault & Proof", "Sign in as ali_saeed; inspect AES-GCM + ECDSA P-256 verification.", INDIGO),
        ("2", "Controlled Sharing", "Share via RSA-OAEP & open zero-knowledge #key= link in incognito.", COBALT),
        ("3", "IDOR & Admin Block", "Verify abuzar & sec_admin receive HTTP 403 on private doc.", ROSE),
        ("4", "Revoke & Audit Check", "Revoke viewer (DEK v2 rotation) & detect SQLite audit tampering.", EMERALD),
    ]
    _add_rect(s11, 6.8, 1.45, 5.98, 5.38, CARD, border=BORDER, radius=0.03)
    _add_badge(s11, 7.02, 1.63, 2.1, 0.28, "LIVE DEMO SEQUENCE", INDIGO_SOFT, INDIGO)
    for idx, (num, dtitle, dbody, dcol) in enumerate(demo_steps):
        dy = 2.08 + idx * 1.15
        _add_badge(s11, 7.02, dy + 0.08, 0.48, 0.48, num, dcol, WHITE)
        dtb = s11.shapes.add_textbox(PptxInches(7.65), PptxInches(dy), PptxInches(4.95), PptxInches(0.98))
        dtf = dtb.text_frame
        dtf.word_wrap = True
        dp0 = dtf.paragraphs[0]
        dp0.text = dtitle
        dp0.font.size = PptxPt(13)
        dp0.font.bold = True
        dp0.font.color.rgb = dcol
        dp1 = dtf.add_paragraph()
        dp1.text = dbody
        dp1.font.size = PptxPt(11.5)
        dp1.font.color.rgb = TEXT

    prs.save(out_path)


def build_zip() -> None:
    exclude_parts = {"__pycache__", ".pytest_cache", ".venv", "venv", ".git"}
    with zipfile.ZipFile(ZIP_OUT, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(ROOT.rglob("*")):
            if path.is_dir():
                continue
            rel = path.relative_to(ROOT)
            if any(part in exclude_parts for part in rel.parts):
                continue
            if rel.parts[0] == "data" and path.name != ".gitkeep":
                continue
            if rel.parts[:2] == ("storage", "blobs") and path.name != ".gitkeep":
                continue
            if rel.parts[0] == "keys" and path.name != ".gitkeep":
                continue
            if path.suffix in {".pyc", ".pyo", ".zip", ".docx", ".pptx"}:
                continue
            zf.write(path, arcname=str(Path("Vault-Docs") / rel))


def _safe_save(save_fn, target: Path) -> Path:
    try:
        save_fn(str(target))
        return target
    except PermissionError:
        fallback = target.with_name(f"{target.stem}_updated{target.suffix}")
        save_fn(str(fallback))
        print(f"WARNING: {target.name} is open/locked; saved updated copy to {fallback.name}")
        return fallback


def main() -> None:
    evidence = json.loads(EVIDENCE_JSON.read_text(encoding="utf-8"))
    docx_written = _safe_save(lambda p: build_docx_to(evidence, p), DOCX_OUT)
    pptx_written = _safe_save(lambda p: build_pptx_to(evidence, p), PPTX_OUT)

    # Also export PDF copies using MS Office (docx2pdf / PowerPoint COM) if available
    try:
        from docx2pdf import convert as docx2pdf_convert
        pdf_target = PDF_OUT if docx_written == DOCX_OUT else docx_written.with_suffix(".pdf")
        docx2pdf_convert(str(docx_written), str(pdf_target))
        print("Generated:", pdf_target)
    except Exception as exc:
        print("Skipped DOCX->PDF conversion:", exc)

    build_zip()
    print("Generated:", docx_written)
    print("Generated:", pptx_written)
    print("Generated:", ZIP_OUT)


if __name__ == "__main__":
    main()
