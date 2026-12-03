"""Convenience launcher for Vault-Docs (seeds demo data on first run and starts Uvicorn)."""

from __future__ import annotations

import argparse
import uvicorn

from app.seed import seed_demo_environment


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Vault-Docs Secure Document Management System")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--reset-demo", action="store_true", help="Reset and re-seed sanitized demo data")
    args = parser.parse_args()

    res = seed_demo_environment(reset=args.reset_demo)
    print(f"[Vault-Docs] Demo environment status: {res}")
    print(f"[Vault-Docs] Open http://{args.host}:{args.port} in your browser")
    uvicorn.run("app.main:app", host=args.host, port=args.port, reload=False)


if __name__ == "__main__":
    main()
