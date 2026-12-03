"""Launch live Vault-Docs server, drive real WebCrypto browser flows via Chrome, and capture screenshots."""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.config import Settings
from app.database import get_db
from app.seed import seed_demo_environment


SCREENSHOTS_DIR = ROOT / "docs" / "screenshots"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_for_server(url: str, timeout: float = 15.0) -> None:
    import urllib.request
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.25)
    raise RuntimeError("Server did not start within timeout.")


def capture_all() -> list[str]:
    SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)
    saved: list[str] = []

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        data_dir = tmp / "data"
        storage_dir = tmp / "storage" / "blobs"
        keys_dir = tmp / "keys"
        settings = Settings(
            base_dir=tmp,
            data_dir=data_dir,
            storage_dir=storage_dir,
            keys_dir=keys_dir,
            db_path=data_dir / "vaultdocs.db",
            audit_hmac_key_path=keys_dir / "audit_hmac.key",
            server_master_key_path=keys_dir / "server_master.key",
            prelogin_pepper_path=keys_dir / "prelogin_pepper.key",
            audit_anchor_path=keys_dir / "audit_anchor.json",
            audit_mirror_path=keys_dir / "audit_mirror.jsonl",
        )
        seed_res = seed_demo_environment(settings, reset=True)
        shared_doc_id = seed_res["documents"][0]

        port = free_port()
        env = os.environ.copy()
        env["VAULTDOCS_BASE_DIR"] = str(tmp)
        env["VAULTDOCS_DATA_DIR"] = str(data_dir)
        env["VAULTDOCS_STORAGE_DIR"] = str(storage_dir)
        env["VAULTDOCS_KEYS_DIR"] = str(keys_dir)
        env["VAULTDOCS_DB_PATH"] = str(data_dir / "vaultdocs.db")

        proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port)],
            cwd=str(ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        base_url = f"http://127.0.0.1:{port}"
        try:
            wait_for_server(f"{base_url}/api/health")
            with sync_playwright() as p:
                browser = p.chromium.launch(channel="chrome", headless=True)
                ctx = browser.new_context(viewport={"width": 1366, "height": 860})
                page = ctx.new_page()
                console_errors: list[str] = []
                page.on("pageerror", lambda err: console_errors.append(str(err)))

                # 1. Login Page
                page.goto(base_url, wait_until="networkidle")
                page.wait_for_timeout(300)
                p1 = SCREENSHOTS_DIR / "01_login_page.png"
                page.screenshot(path=str(p1), full_page=True)
                saved.append(p1.name)

                # 2. Sign in as Owner via WebCrypto
                page.click('button.demo-fill[data-user="ali_saeed"]')
                page.click('#login-form button[type="submit"]')
                page.wait_for_selector("#dashboard-view:not(.hidden)", timeout=15000)
                page.wait_for_selector(".doc-item", timeout=10000)
                page.wait_for_timeout(400)
                p2 = SCREENSHOTS_DIR / "02_owner_vault_dashboard.png"
                page.screenshot(path=str(p2), full_page=True)
                saved.append(p2.name)

                # 3. Inspect & Decrypt Document
                page.click(f'.btn-open-doc[data-id="{shared_doc_id}"]')
                page.wait_for_selector("#modal-viewer:not(.hidden)", timeout=10000)
                page.wait_for_timeout(400)
                p3 = SCREENSHOTS_DIR / "03_document_inspector_decrypted.png"
                page.screenshot(path=str(p3), full_page=False)
                saved.append(p3.name)
                page.click('#modal-viewer .btn-close')

                # 4. Share Modal & Generate Zero-Knowledge Link
                page.click(f'.btn-share-doc[data-id="{shared_doc_id}"]')
                page.wait_for_selector("#modal-share:not(.hidden)", timeout=10000)
                page.wait_for_selector("#share-grants-list .doc-item", timeout=10000)
                page.click('#share-link-form button[type="submit"]')
                page.wait_for_selector("#generated-link-box:not(.hidden)", timeout=10000)
                share_url = page.inner_text("#generated-link-box code").strip()
                page.wait_for_timeout(300)
                p4 = SCREENSHOTS_DIR / "04_share_and_revocation_modal.png"
                page.screenshot(path=str(p4), full_page=False)
                saved.append(p4.name)
                page.click('#modal-share .btn-close')

                # 5. Open Share Link in Separate Incognito Context
                anon_ctx = browser.new_context(viewport={"width": 1200, "height": 760})
                anon_page = anon_ctx.new_page()
                anon_page.goto(share_url, wait_until="networkidle")
                anon_page.wait_for_selector("#share-result:not(.hidden)", timeout=10000)
                anon_page.wait_for_timeout(300)
                p5 = SCREENSHOTS_DIR / "05_share_link_viewer.png"
                anon_page.screenshot(path=str(p5), full_page=True)
                saved.append(p5.name)
                anon_ctx.close()

                # Logout Owner and Login as Security Admin
                page.click("#btn-logout")
                page.wait_for_selector("#auth-view:not(.hidden)", timeout=10000)
                page.click('button.demo-fill[data-user="sec_admin"]')
                page.click('#login-form button[type="submit"]')
                page.wait_for_selector("#admin-section:not(.hidden)", timeout=15000)
                page.click("#btn-verify-audit")
                page.wait_for_selector("#audit-verify-banner.status-ok", timeout=10000)
                page.wait_for_timeout(350)
                p6 = SCREENSHOTS_DIR / "06_admin_console_audit_verified.png"
                page.screenshot(path=str(p6), full_page=True)
                saved.append(p6.name)

                # 7. Simulate Audit Log Tampering & Anomaly Detection
                with get_db(settings) as conn:
                    conn.execute("UPDATE audit_logs SET status='DENIED', action='TAMPERED_ENTRY' WHERE seq=2")
                page.click("#btn-verify-audit")
                page.wait_for_selector("#audit-verify-banner.status-err", timeout=10000)
                page.wait_for_timeout(350)
                p7 = SCREENSHOTS_DIR / "07_audit_tampering_detected.png"
                page.screenshot(path=str(p7), full_page=False)
                saved.append(p7.name)

                if console_errors:
                    raise RuntimeError(f"Browser page errors detected: {console_errors}")
                browser.close()
        finally:
            proc.terminate()
            proc.wait(timeout=5)
    return saved


if __name__ == "__main__":
    files = capture_all()
    print("Captured screenshots:", files)
