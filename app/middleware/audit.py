"""
app/middleware/audit.py
=======================
Middleware that assigns a unique correlation ID to every request and
injects it into the structlog context so all log lines within that
request are automatically tagged with the same ``request_id``.

The request ID is:
1. Taken from the ``X-Request-ID`` header if present (Cloudflare / load
   balancer may set this).
2. Generated as a UUID4 otherwise.

The ID is echoed back in the ``X-Request-ID`` response header so clients
can include it in support tickets.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable

import structlog
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from app.core.logging import get_logger

logger = get_logger(__name__)


class RequestAuditMiddleware(BaseHTTPMiddleware):
    """
    Per-request structured logging context injection.

    Sets ``request_id``, ``method``, ``path``, and ``client_ip`` in the
    structlog contextvars context so they appear on every log line emitted
    during the lifetime of the request.
    """

    async def dispatch(self, request: Request, call_next: Callable) -> Response:  # type: ignore[override]
        # Clear any leftover context from the previous request in this thread
        structlog.contextvars.clear_contextvars()

        # Determine request ID
        request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())

        # Client IP (respects X-Forwarded-For set by Cloudflare / reverse proxy)
        forwarded_for = request.headers.get("X-Forwarded-For", "")
        client_ip = forwarded_for.split(",")[0].strip() if forwarded_for else (
            request.client.host if request.client else "unknown"
        )

        # Bind context for all log lines within this request
        structlog.contextvars.bind_contextvars(
            request_id=request_id,
            method=request.method,
            path=request.url.path,
            client_ip=client_ip,
        )

        logger.info("request.started")

        response: Response = await call_next(request)

        logger.info(
            "request.completed",
            status_code=response.status_code,
        )

        # Echo the request ID back to the caller
        response.headers["X-Request-ID"] = request_id

        structlog.contextvars.clear_contextvars()
        return response
