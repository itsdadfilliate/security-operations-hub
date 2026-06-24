"""
app/middleware/security_headers.py
===================================
Middleware that injects security-hardening HTTP response headers.

Applied globally to every response — no endpoint needs to set these
individually.  Headers follow OWASP recommendations for API services.
"""

from __future__ import annotations

from collections.abc import Callable

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """
    Add security headers to every HTTP response.

    Headers set:
    - ``X-Content-Type-Options: nosniff`` — prevent MIME sniffing.
    - ``X-Frame-Options: DENY`` — prevent clickjacking.
    - ``X-XSS-Protection: 0`` — disabled (modern browsers use CSP instead).
    - ``Strict-Transport-Security`` — enforce HTTPS.
    - ``Referrer-Policy`` — minimize information leakage.
    - ``Cache-Control`` — prevent caching of API responses.
    - ``Permissions-Policy`` — disable browser features not needed by an API.
    - ``Content-Security-Policy`` — restrict resource loading.
    - ``X-Request-ID`` — echo the request correlation ID.
    """

    async def dispatch(self, request: Request, call_next: Callable) -> Response:  # type: ignore[override]
        response: Response = await call_next(request)

        # Prevent MIME type sniffing
        response.headers["X-Content-Type-Options"] = "nosniff"

        # Prevent clickjacking (API servers don't serve in iframes)
        response.headers["X-Frame-Options"] = "DENY"

        # Modern browsers use CSP; this header is kept for legacy compat
        response.headers["X-XSS-Protection"] = "0"

        # Enforce HTTPS for 1 year including subdomains
        response.headers["Strict-Transport-Security"] = (
            "max-age=31536000; includeSubDomains; preload"
        )

        # Don't send referrer information to third parties
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

        # API responses must not be cached by intermediaries
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
        response.headers["Pragma"] = "no-cache"

        # Restrict browser permissions (API servers don't need any)
        response.headers["Permissions-Policy"] = (
            "accelerometer=(), camera=(), geolocation=(), gyroscope=(), "
            "magnetometer=(), microphone=(), payment=(), usb=()"
        )

        # Minimal CSP for an API (no HTML served, so this is a safety net)
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"

        # Remove server banner
        response.headers.pop("Server", None)
        response.headers.pop("X-Powered-By", None)

        return response
