"""
app/core/rate_limiter.py
========================
Rate limiting setup using slowapi (built on ``limits`` library).

The limiter is configured globally and applied to individual routes
via the ``@limiter.limit(...)`` decorator or as a dependency.

Usage in a router:
    from app.core.rate_limiter import limiter

    @router.get("/resource")
    @limiter.limit("50/minute")
    async def get_resource(request: Request) -> dict:
        ...

The key function identifies clients by API key header first, then by IP.
"""

from __future__ import annotations

from collections.abc import Callable

from slowapi import Limiter
from slowapi.util import get_remote_address
from starlette.requests import Request

from app.config import settings


def _get_client_identity(request: Request) -> str:
    """
    Identify the rate-limit bucket for a request.

    Priority:
    1. API key header value (so different API keys get separate buckets)
    2. Forwarded IP (X-Forwarded-For, set by load balancer / Cloudflare)
    3. Direct remote address
    """
    api_key = request.headers.get(settings.api_key_header, "")
    if api_key:
        # Use only the first 12 chars of the key as the bucket identifier
        # to avoid storing full credentials in the rate-limit store.
        return f"apikey:{api_key[:12]}"

    forwarded_for = request.headers.get("X-Forwarded-For", "")
    if forwarded_for:
        # Take the first (leftmost) IP — the original client
        return f"ip:{forwarded_for.split(',')[0].strip()}"

    return f"ip:{get_remote_address(request)}"


limiter = Limiter(
    key_func=_get_client_identity,
    default_limits=[settings.rate_limit_default] if settings.rate_limit_enabled else [],
    storage_uri=settings.rate_limit_storage,
    enabled=settings.rate_limit_enabled,
)
