"""Python client-side E2EE cryptography compatible byte-for-byte with browser WebCrypto."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import uuid
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .security import b64url_decode, b64url_encode, build_doc_signature_payload, sha256_hex


PBKDF2_ITERATIONS = 310_000


def _int_to_b64url(val: int, min_length: int | None = None) -> str:
    length = min_length if min_length is not None else max(1, (val.bit_length() + 7) // 8)
    return b64url_encode(val.to_bytes(length, "big"))


def derive_client_secrets(password: str, kdf_salt_b64: str) -> tuple[str, bytes]:
    """Derive domain-separated auth_secret (sent to server) and 256-bit KEK (never leaves client)."""
    salt_raw = base64.b64decode(kdf_salt_b64.encode("ascii"))
    pw_bytes = password.encode("utf-8")

    auth_kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt_raw + b":vaultdocs-auth-v1",
        iterations=PBKDF2_ITERATIONS,
    )
    auth_bits = auth_kdf.derive(pw_bytes)
    auth_secret = base64.b64encode(hashlib.sha256(auth_bits).digest()).decode("ascii")

    kek_kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt_raw + b":vaultdocs-kek-v1",
        iterations=PBKDF2_ITERATIONS,
    )
    kek = kek_kdf.derive(pw_bytes)
    return auth_secret, kek


@dataclass
class ClientIdentity:
    username: str
    kdf_salt_b64: str
    auth_secret: str
    kek: bytes
    enc_private_key: rsa.RSAPrivateKey
    sign_private_key: ec.EllipticCurvePrivateKey
    public_enc_key_jwk: str
    public_sign_key_jwk: str
    encrypted_private_bundle: str


def generate_client_identity(username: str, password: str) -> ClientIdentity:
    """Create RSA-OAEP-256 + ECDSA P-256 keypairs and encrypt private keys with user KEK."""
    kdf_salt_b64 = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
    auth_secret, kek = derive_client_secrets(password, kdf_salt_b64)

    enc_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    sign_priv = ec.generate_private_key(ec.SECP256R1())

    enc_pub_nums = enc_priv.public_key().public_numbers()
    public_enc_jwk = json.dumps(
        {
            "kty": "RSA",
            "n": _int_to_b64url(enc_pub_nums.n),
            "e": _int_to_b64url(enc_pub_nums.e),
            "alg": "RSA-OAEP-256",
            "ext": True,
        },
        separators=(",", ":"),
    )

    sign_pub_nums = sign_priv.public_key().public_numbers()
    public_sign_jwk = json.dumps(
        {
            "kty": "EC",
            "crv": "P-256",
            "x": _int_to_b64url(sign_pub_nums.x, min_length=32),
            "y": _int_to_b64url(sign_pub_nums.y, min_length=32),
            "ext": True,
        },
        separators=(",", ":"),
    )

    encrypted_bundle = encrypt_private_bundle(username, kek, enc_priv, sign_priv)
    return ClientIdentity(
        username=username,
        kdf_salt_b64=kdf_salt_b64,
        auth_secret=auth_secret,
        kek=kek,
        enc_private_key=enc_priv,
        sign_private_key=sign_priv,
        public_enc_key_jwk=public_enc_jwk,
        public_sign_key_jwk=public_sign_jwk,
        encrypted_private_bundle=encrypted_bundle,
    )


def encrypt_private_bundle(
    username: str,
    kek: bytes,
    enc_priv: rsa.RSAPrivateKey,
    sign_priv: ec.EllipticCurvePrivateKey,
) -> str:
    """Serialize PKCS8 private keys and encrypt with AES-256-GCM under KEK."""
    enc_der = enc_priv.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    sign_der = sign_priv.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    bundle_json = json.dumps(
        {
            "enc_priv_pkcs8_b64": base64.b64encode(enc_der).decode("ascii"),
            "sign_priv_pkcs8_b64": base64.b64encode(sign_der).decode("ascii"),
        },
        separators=(",", ":"),
    ).encode("utf-8")
    iv = secrets.token_bytes(12)
    aad = f"vaultdocs-keybundle:{username}".encode("utf-8")
    ct = AESGCM(kek).encrypt(iv, bundle_json, aad)
    return base64.b64encode(iv + ct).decode("ascii")


def unlock_private_bundle(
    username: str,
    kek: bytes,
    encrypted_bundle_b64: str,
) -> tuple[rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey]:
    """Decrypt and load RSA-OAEP and ECDSA P-256 private keys in client memory."""
    raw = base64.b64decode(encrypted_bundle_b64.encode("ascii"))
    iv, ct = raw[:12], raw[12:]
    aad = f"vaultdocs-keybundle:{username}".encode("utf-8")
    plain = AESGCM(kek).decrypt(iv, ct, aad)
    parsed = json.loads(plain.decode("utf-8"))
    enc_der = base64.b64decode(parsed["enc_priv_pkcs8_b64"].encode("ascii"))
    sign_der = base64.b64decode(parsed["sign_priv_pkcs8_b64"].encode("ascii"))
    enc_priv = serialization.load_der_private_key(enc_der, password=None)
    sign_priv = serialization.load_der_private_key(sign_der, password=None)
    return enc_priv, sign_priv


def rsa_public_from_jwk(public_jwk_json: str) -> rsa.RSAPublicKey:
    jwk = json.loads(public_jwk_json)
    n = int.from_bytes(b64url_decode(jwk["n"]), "big")
    e = int.from_bytes(b64url_decode(jwk["e"]), "big")
    return rsa.RSAPublicNumbers(e=e, n=n).public_key()


def wrap_dek_for_user(recipient_pub_jwk: str, dek: bytes) -> str:
    """Wrap 256-bit DEK with recipient's RSA-OAEP-256 public key."""
    pub = rsa_public_from_jwk(recipient_pub_jwk)
    wrapped = pub.encrypt(
        dek,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return base64.b64encode(wrapped).decode("ascii")


def unwrap_dek(enc_priv: rsa.RSAPrivateKey, wrapped_dek_b64: str) -> bytes:
    """Unwrap 256-bit DEK using user's RSA-OAEP-256 private key."""
    wrapped = base64.b64decode(wrapped_dek_b64.encode("ascii"))
    return enc_priv.decrypt(
        wrapped,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def sign_document_digest(
    sign_priv: ec.EllipticCurvePrivateKey,
    doc_id: str,
    version: int,
    ciphertext_sha256: str,
    metadata_sha256: str,
) -> str:
    """Sign document digest using ECDSA P-256 and output 64-byte IEEE P1363 (r||s) base64."""
    msg = build_doc_signature_payload(doc_id, version, ciphertext_sha256, metadata_sha256)
    der_sig = sign_priv.sign(msg, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return base64.b64encode(raw_sig).decode("ascii")


def build_encrypted_document_payload(
    *,
    doc_id: str | None = None,
    version: int = 1,
    title: str,
    filename: str,
    mime_type: str,
    notes: str,
    plaintext: bytes,
    owner_pub_enc_jwk: str,
    signer_priv_key: ec.EllipticCurvePrivateKey,
    dek: bytes | None = None,
) -> tuple[dict[str, Any], bytes]:
    """Encrypt document bytes + metadata with AES-256-GCM, wrap DEK, and sign."""
    doc_id = doc_id or str(uuid.uuid4())
    dek = dek or secrets.token_bytes(32)

    iv_doc = secrets.token_bytes(12)
    aad_doc = f"{doc_id}:{version}".encode("utf-8")
    blob_bytes = iv_doc + AESGCM(dek).encrypt(iv_doc, plaintext, aad_doc)

    meta_obj = {
        "title": title,
        "filename": filename,
        "mime_type": mime_type,
        "notes": notes,
    }
    meta_bytes = json.dumps(meta_obj, separators=(",", ":")).encode("utf-8")
    iv_meta = secrets.token_bytes(12)
    aad_meta = f"{doc_id}:meta:{version}".encode("utf-8")
    encrypted_metadata = base64.b64encode(
        iv_meta + AESGCM(dek).encrypt(iv_meta, meta_bytes, aad_meta)
    ).decode("ascii")

    ct_sha = sha256_hex(blob_bytes)
    meta_sha = sha256_hex(encrypted_metadata.encode("utf-8"))
    signature_b64 = sign_document_digest(signer_priv_key, doc_id, version, ct_sha, meta_sha)
    wrapped_dek_b64 = wrap_dek_for_user(owner_pub_enc_jwk, dek)

    payload = {
        "doc_id": doc_id,
        "version": version,
        "encrypted_metadata": encrypted_metadata,
        "wrapped_dek_b64": wrapped_dek_b64,
        "ciphertext_b64": base64.b64encode(blob_bytes).decode("ascii"),
        "ciphertext_sha256": ct_sha,
        "metadata_sha256": meta_sha,
        "signature_b64": signature_b64,
    }
    return payload, dek


def decrypt_document_bytes(
    dek: bytes,
    doc_id: str,
    version: int,
    blob_bytes: bytes,
) -> bytes:
    """Decrypt AES-256-GCM document blob bound to doc_id and version AAD."""
    iv, ct = blob_bytes[:12], blob_bytes[12:]
    aad_doc = f"{doc_id}:{version}".encode("utf-8")
    return AESGCM(dek).decrypt(iv, ct, aad_doc)


def decrypt_metadata_obj(
    dek: bytes,
    doc_id: str,
    version: int,
    encrypted_metadata_b64: str,
) -> dict[str, Any]:
    """Decrypt AES-256-GCM metadata envelope."""
    raw = base64.b64decode(encrypted_metadata_b64.encode("ascii"))
    iv, ct = raw[:12], raw[12:]
    aad_meta = f"{doc_id}:meta:{version}".encode("utf-8")
    plain = AESGCM(dek).decrypt(iv, ct, aad_meta)
    return json.loads(plain.decode("utf-8"))


def wrap_dek_for_share_link(dek: bytes) -> tuple[str, str]:
    """Generate random 256-bit link key (for URL fragment) and wrap DEK under it."""
    link_key = secrets.token_bytes(32)
    iv = secrets.token_bytes(12)
    wrapped = iv + AESGCM(link_key).encrypt(iv, dek, b"vaultdocs-sharelink-v1")
    return b64url_encode(link_key), base64.b64encode(wrapped).decode("ascii")


def unwrap_dek_from_share_link(link_key_b64url: str, wrapped_dek_by_link_b64: str) -> bytes:
    """Recover DEK using link key taken from URL fragment."""
    link_key = b64url_decode(link_key_b64url)
    raw = base64.b64decode(wrapped_dek_by_link_b64.encode("ascii"))
    iv, ct = raw[:12], raw[12:]
    return AESGCM(link_key).decrypt(iv, ct, b"vaultdocs-sharelink-v1")
