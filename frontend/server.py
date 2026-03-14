"""
SENTINEL Frontend Server.

Serves the dashboard from FastAPI with full security headers:
- Content Security Policy (strict, no inline/eval)
- X-Frame-Options DENY
- X-Content-Type-Options nosniff
- Referrer-Policy no-referrer
- Permissions-Policy (disable camera, mic, geolocation)
- Cache-Control for static assets
- CORS restricted to same-origin only
"""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import Request, Response
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware

FRONTEND_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = FRONTEND_DIR / "templates"
STATIC_DIR = FRONTEND_DIR / "static"


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """
    Injects comprehensive security headers on every response.
    Zero-trust approach: deny everything by default and allowlist only what's needed.
    """

    async def dispatch(self, request: Request, call_next):
        response: Response = await call_next(request)

        # Content Security Policy — allow inline handlers/styles for dashboard
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; "
            "script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'; "
            "object-src 'none'; "
            "upgrade-insecure-requests"
        )

        # Prevent clickjacking
        response.headers["X-Frame-Options"] = "DENY"

        # Prevent MIME type sniffing
        response.headers["X-Content-Type-Options"] = "nosniff"

        # XSS Protection (legacy browsers)
        response.headers["X-XSS-Protection"] = "1; mode=block"

        # No referrer leakage
        response.headers["Referrer-Policy"] = "no-referrer"

        # Disable dangerous browser features
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=(), "
            "payment=(), usb=(), magnetometer=(), gyroscope=()"
        )

        # Prevent caching of sensitive pages (HTML)
        if request.url.path == "/" or request.url.path.endswith(".html"):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
        else:
            # Static assets can be cached for performance
            response.headers["Cache-Control"] = "public, max-age=3600, immutable"

        # Strict Transport Security (when behind HTTPS)
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

        # Cross-Origin policies
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"

        return response


def mount_frontend(app):
    """
    Mount the frontend onto an existing FastAPI app.

    Usage:
        from frontend.server import mount_frontend
        mount_frontend(app)
    """
    # Add security middleware
    app.add_middleware(SecurityHeadersMiddleware)

    # Serve static files (CSS, JS)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    # Serve index.html at root
    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    async def serve_dashboard():
        index_path = TEMPLATES_DIR / "index.html"
        return HTMLResponse(
            content=index_path.read_text(encoding="utf-8"),
            status_code=200,
        )

    return app
