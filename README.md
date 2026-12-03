# Vault-Docs — Zero-Knowledge Secure Document Management System

**Course:** CS3002 – Information Security (Semester Project)  
**Institution:** FAST-NUCES, Chiniot–Faisalabad Campus  
**Instructor:** Mam Kanwal Naz  
**Section:** SE-B  
**Repository:** https://github.com/MuhammadAnas4774/Vault-Docs.git  

### Team Members
| Name | Roll Number |
| :--- | :--- |
| Muhammad Anas | `23F-3094` |
| Umar Afzal | `23F-3106` |
| Usman Bajwa | `23F-3010` |

---

## 1. Security Objective & Core Architecture

**Vault-Docs** is a defensible, zero-knowledge End-to-End Encrypted (E2EE) Document Management System. Rather than trusting the web server or database with plaintext documents, encryption/decryption and digital signing occur inside the user's browser via the **Web Crypto API** (matched identically by `app/client_crypto.py` for automated verification):

- **Data Storage Separation:**
  - `data/vaultdocs.db` (SQLite): Stores user accounts, Argon2id verifier hashes, public JWKs, password-protected private key bundles, wrapped DEKs, ACL grants, and tamper-evident `audit_logs`.
  - `storage/blobs/*.bin`: Stores opaque `AES-256-GCM` ciphertext blobs (`12B IV || ciphertext || 16B tag`) completely detached from filenames, titles, and user identifiers.
  - `keys/`: Isolated server key boundary (`audit_hmac.key`, `server_master.key`, `prelogin_pepper.key`, `audit_anchor.json`, `audit_mirror.jsonl`) stored outside the SQLite database.
- **Cryptographic Protection (Zero Custom Crypto):**
  - **Key Derivation & Auth Separation:** `PBKDF2-HMAC-SHA256` (310,000 iterations) splits the user's passphrase into a server-verified `auth_secret` (hashed server-side with **Argon2id**) and a client-only 256-bit **KEK** (never sent to the server).
  - **Envelope Encryption:** Every document receives a fresh 256-bit random **DEK** (`AES-256-GCM`) encrypting both content (AAD bound to `doc_id:version`) and metadata (`title`, `filename`, `mime_type`, `notes`).
  - **Asymmetric Key Wrapping & Integrity:** DEKs are wrapped per authorized user with **RSA-OAEP-2048 (SHA-256)**. Every document version digest (`doc_id`, `version`, `ciphertext_sha256`, `metadata_sha256`) is signed with **ECDSA P-256**.
  - **Multi-Factor Authentication:** Optional **TOTP (RFC 6238)** 2FA + 8 single-use **recovery codes** (hashed with HMAC-SHA256) + brute-force lockout (5 attempts).
- **Access Control & Controlled Sharing:**
  - **RBAC + DAC:** System roles (`admin`, `user`) + document-level grants (`owner`, `editor`, `viewer`) enforced server-side on every request with `HttpOnly` sessions and `X-CSRF-Token` validation.
  - **Least-Privilege Admin:** Administrators manage user status and verify audit trails/anomalies **without** access to confidential user documents or DEKs.
  - **Zero-Knowledge Expiring Share Links:** URL `#key=<link_key>` fragment stays client-side; server enforces expiry, download caps, and instant revocation.
  - **Cryptographic Revocation:** Revoking a user immediately blocks API access and supports rotating to a fresh DEK for version $v+1$.
- **Tamper-Evident Auditing:**
  - Every security event is SHA-256 hash-chained (`prev_hash -> entry_hash`), signed with an external `HMAC-SHA256` key, and mirrored to an external tail anchor to detect edits, mid-chain deletions, and tail truncation.

---

## 2. Setup & Running Locally

### Prerequisites
- **Python 3.12+** (tested on Windows 11 with Python 3.12.10)

### Installation
```bash
git clone https://github.com/MuhammadAnas4774/Vault-Docs.git
cd Vault-Docs
python -m pip install -r requirements.txt
```

### Seed Sanitized Demo Data & Launch Server
```bash
python run.py --reset-demo
```
Then open `http://127.0.0.1:8000` in your browser.

> **Sanitized Test Accounts (No Real Secrets):**
> - `ali_saeed` / `DemoAliSaeed!Pass2026` (Document Owner)
> - `abuzar` / `DemoAbuzar!Pass2026` (Shared Editor)
> - `ali` / `DemoAli!Pass2026` (Shared Viewer)
> - `sec_admin` / `DemoAdmin!Pass2026` (Security Administrator — no access to user documents)

---

## 3. Running Tests & Adversarial Evidence

```bash
# Run all 14 unit + adversarial security tests
python -m pytest -v

# Regenerate structured evidence report for all 7 Part 3 scenarios
python scripts/run_adversarial_tests.py

# Regenerate architecture & threat-model diagrams
python scripts/generate_diagrams.py
```

---

## 4. Visual Diagrams & Screenshots

- Architecture, Cryptographic Lifecycle, Threat Model, and DB Schema diagrams: [`docs/diagrams/`](docs/diagrams/)
- Live WebCrypto UI & Adversarial Verification screenshots: [`docs/screenshots/`](docs/screenshots/)
- Automated 7-Scenario Evidence Log: [`docs/adversarial_evidence.txt`](docs/adversarial_evidence.txt)

---

## 5. External Libraries & References Cited

1. **FastAPI & Starlette** — Web framework and HTTP security middleware ([fastapi.tiangolo.com](https://fastapi.tiangolo.com/)).
2. **PyCA `cryptography`** — Standard AES-256-GCM, RSA-OAEP, ECDSA P-256, PBKDF2, and HMAC implementations ([cryptography.io](https://cryptography.io/)).
3. **`argon2-cffi`** — OWASP-aligned Argon2id password hashing ([argon2-cffi.readthedocs.io](https://argon2-cffi.readthedocs.io/)).
4. **`pyotp`** — RFC 6238 TOTP Multi-Factor Authentication ([pyauth.github.io/pyotp](https://pyauth.github.io/pyotp/)).
5. **W3C Web Cryptography API** — Native browser cryptographic primitives (`SubtleCrypto`).
6. **NIST SP 800-38D / SP 800-132 & OWASP Cheat Sheets** — AES-GCM, PBKDF2 iteration guidance, Authentication, Session, and Logging best practices.
