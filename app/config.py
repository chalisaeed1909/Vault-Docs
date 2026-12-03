"""Application configuration and cryptographic key boundary management."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent


@dataclass
class Settings:
    """Runtime paths and security parameters separated from database storage."""

    base_dir: Path
    data_dir: Path
    storage_dir: Path
    keys_dir: Path
    db_path: Path
    audit_hmac_key_path: Path
    server_master_key_path: Path
    prelogin_pepper_path: Path
    audit_anchor_path: Path
    audit_mirror_path: Path
    session_ttl_minutes: int = 120
    mfa_challenge_ttl_minutes: int = 5
    max_failed_logins: int = 5
    lockout_minutes: int = 10
    max_upload_bytes: int = 15 * 1024 * 1024  # 15 MiB

    @classmethod
    def from_env(cls) -> "Settings":
        base_dir = Path(os.environ.get("VAULTDOCS_BASE_DIR", str(PROJECT_ROOT))).resolve()
        data_dir = Path(os.environ.get("VAULTDOCS_DATA_DIR", str(base_dir / "data"))).resolve()
        storage_dir = Path(os.environ.get("VAULTDOCS_STORAGE_DIR", str(base_dir / "storage" / "blobs"))).resolve()
        keys_dir = Path(os.environ.get("VAULTDOCS_KEYS_DIR", str(base_dir / "keys"))).resolve()
        db_path = Path(os.environ.get("VAULTDOCS_DB_PATH", str(data_dir / "vaultdocs.db"))).resolve()
        return cls(
            base_dir=base_dir,
            data_dir=data_dir,
            storage_dir=storage_dir,
            keys_dir=keys_dir,
            db_path=db_path,
            audit_hmac_key_path=keys_dir / "audit_hmac.key",
            server_master_key_path=keys_dir / "server_master.key",
            prelogin_pepper_path=keys_dir / "prelogin_pepper.key",
            audit_anchor_path=keys_dir / "audit_anchor.json",
            audit_mirror_path=keys_dir / "audit_mirror.jsonl",
        )


def _load_or_create_key(path: Path, length: int = 32) -> bytes:
    """Load a binary secret key from disk or generate a fresh CSPRNG key."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raw = path.read_bytes()
        if len(raw) >= length:
            return raw[:length]
    key = secrets.token_bytes(length)
    path.write_bytes(key)
    return key


class KeyRing:
    """Holds server-side symmetric secrets outside the SQLite database."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        settings.data_dir.mkdir(parents=True, exist_ok=True)
        settings.storage_dir.mkdir(parents=True, exist_ok=True)
        settings.keys_dir.mkdir(parents=True, exist_ok=True)
        self.audit_hmac_key = _load_or_create_key(settings.audit_hmac_key_path, 32)
        self.server_master_key = _load_or_create_key(settings.server_master_key_path, 32)
        self.prelogin_pepper = _load_or_create_key(settings.prelogin_pepper_path, 32)


def get_settings() -> Settings:
    """Build current Settings from environment variables."""
    return Settings.from_env()
