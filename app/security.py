"""Trusted cryptographic primitives, Argon2id auth, TOTP 2FA, and ECDSA verification."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# OWASP-aligned Argon2id parameters for server-side verification of client auth_secret
PASSWORD_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
)


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def utc_iso(dt: datetime | None = None) -> str:
    """Serialize UTC datetime in canonical ISO-8601 format."""
    target = dt or utc_now()
    return target.astimezone(timezone.utc).replace(microsecond=0).isoformat()


def parse_iso(value: str | None) -> datetime | None:
    """Parse ISO-8601 timestamp string into timezone-aware UTC datetime."""
    if not value:
        return None
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def b64url_decode(data: str) -> bytes:
    """Decode unpadded or padded base64url strings safely."""
    padded = data + "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def b64url_encode(raw: bytes) -> str:
    """Encode bytes as unpadded base64url."""
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def sha256_hex(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def hmac_sha256_hex(key: bytes, message: bytes) -> str:
    """Return lowercase hexadecimal HMAC-SHA256 digest."""
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def hash_auth_secret(auth_secret: str) -> str:
    """Hash client-derived auth_secret using Argon2id."""
    return PASSWORD_HASHER.hash(auth_secret)


def verify_auth_secret(stored_hash: str, auth_secret: str) -> bool:
    """Constant-time Argon2id verification."""
    try:
        return PASSWORD_HASHER.verify(stored_hash, auth_secret)
    except VerifyMismatchError:
        return False
    except Exception:
        return False


def deterministic_prelogin_salt(pepper: bytes, username: str) -> str:
    """Generate a deterministic fake kdf_salt for non-existent users to prevent enumeration."""
    digest = hmac.new(pepper, f"prelogin:{username.lower()}".encode("utf-8"), hashlib.sha256).digest()
    return base64.b64encode(digest[:16]).decode("ascii")


def encrypt_server_secret(server_master_key: bytes, plaintext: str, aad: str) -> str:
    """Protect sensitive server-held secrets (e.g., TOTP seed) with AES-256-GCM."""
    iv = secrets.token_bytes(12)
    aes = AESGCM(server_master_key)
    ct = aes.encrypt(iv, plaintext.encode("utf-8"), aad.encode("utf-8"))
    return base64.b64encode(iv + ct).decode("ascii")


def decrypt_server_secret(server_master_key: bytes, encoded: str, aad: str) -> str:
    """Decrypt a server-held AES-256-GCM secret."""
    raw = base64.b64decode(encoded.encode("ascii"))
    iv, ct = raw[:12], raw[12:]
    aes = AESGCM(server_master_key)
    return aes.decrypt(iv, ct, aad.encode("utf-8")).decode("utf-8")


def generate_totp_secret() -> str:
    """Generate a base32 TOTP secret."""
    return pyotp.random_base32()


def totp_provisioning_uri(secret: str, username: str, issuer: str = "Vault-Docs") -> str:
    """Create otpauth:// URI for authenticator apps."""
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer)


def verify_totp_code(secret: str, code: str) -> bool:
    """Verify a 6-digit TOTP code allowing +/- 30s clock skew."""
    cleaned = code.strip().replace(" ", "")
    if not cleaned.isdigit() or len(cleaned) != 6:
        return False
    return pyotp.TOTP(secret).verify(cleaned, valid_window=1)


def generate_recovery_codes(count: int = 8) -> list[str]:
    """Generate single-use high-entropy MFA recovery codes."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    codes = []
    for _ in range(count):
        left = "".join(secrets.choice(alphabet) for _ in range(4))
        right = "".join(secrets.choice(alphabet) for _ in range(4))
        codes.append(f"{left}-{right}")
    return codes


def hash_recovery_code(server_master_key: bytes, user_id: str, code: str) -> str:
    """Compute keyed HMAC-SHA256 hash of a normalized recovery code."""
    normalized = code.strip().upper()
    return hmac_sha256_hex(server_master_key, f"{user_id}:{normalized}".encode("utf-8"))


def generate_token(nbytes: int = 32) -> str:
    """Generate a URL-safe CSPRNG token."""
    return secrets.token_urlsafe(nbytes)


def verify_ecdsa_p256_jwk(public_jwk_json: str, message: bytes, signature_b64: str) -> bool:
    """Verify a WebCrypto IEEE P1363 (64-byte r||s) or DER ECDSA P-256 signature."""
    try:
        jwk: dict[str, Any] = json.loads(public_jwk_json)
        if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
            return False
        x = int.from_bytes(b64url_decode(jwk["x"]), "big")
        y = int.from_bytes(b64url_decode(jwk["y"]), "big")
        pub_numbers = ec.EllipticCurvePublicNumbers(x=x, y=y, curve=ec.SECP256R1())
        pub_key = pub_numbers.public_key()

        sig_raw = base64.b64decode(signature_b64.encode("ascii"))
        if len(sig_raw) == 64:
            r = int.from_bytes(sig_raw[:32], "big")
            s = int.from_bytes(sig_raw[32:], "big")
            der_sig = encode_dss_signature(r, s)
        else:
            der_sig = sig_raw

        pub_key.verify(der_sig, message, ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


def build_doc_signature_payload(
    doc_id: str,
    version: int,
    ciphertext_sha256: str,
    metadata_sha256: str,
) -> bytes:
    """Build canonical signing message tying doc identity, version, ciphertext, and metadata."""
    canonical = f"VAULTDOCS:v1:{doc_id}:{version}:{ciphertext_sha256}:{metadata_sha256}"
    return canonical.encode("utf-8")


def future_iso(minutes: int) -> str:
    """Return UTC ISO timestamp `minutes` from now."""
    return utc_iso(utc_now() + timedelta(minutes=minutes))
