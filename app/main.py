"""FastAPI application entrypoint, security headers middleware, and page routes."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.base import BaseHTTPMiddleware

from .admin import router as admin_router
from .auth import router as auth_router
from .config import KeyRing, Settings, get_settings
from .database import init_db
from .documents import router as documents_router


PROJECT_ROOT = Path(__file__).resolve().parent.parent


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach defensive HTTP security headers on every response."""

    async def dispatch(self, request: Request, call_next) -> Response:
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self';"
        )
        return response


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    """Create and configure a Vault-Docs FastAPI application instance."""
    settings = custom_settings or get_settings()
    keyring = KeyRing(settings)
    init_db(settings)

    app = FastAPI(
        title="Vault-Docs — Secure Document Management System",
        version="1.0.0",
        docs_url="/api/docs",
        redoc_url=None,
    )
    app.state.settings = settings
    app.state.keyring = keyring

    app.add_middleware(SecurityHeadersMiddleware)
    app.mount("/static", StaticFiles(directory=str(PROJECT_ROOT / "static")), name="static")
    templates = Jinja2Templates(directory=str(PROJECT_ROOT / "templates"))

    app.include_router(auth_router)
    app.include_router(documents_router)
    app.include_router(admin_router)

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request):
        return templates.TemplateResponse(request, "index.html", {"share_token": None})

    @app.get("/share/{link_token}", response_class=HTMLResponse)
    def share_view(request: Request, link_token: str):
        resp = templates.TemplateResponse(request, "index.html", {"share_token": link_token})
        resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
        resp.headers["Referrer-Policy"] = "no-referrer"
        return resp

    @app.get("/api/health")
    def health():
        return {"status": "ok", "service": "vault-docs"}

    return app


app = create_app()
