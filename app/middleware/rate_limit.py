"""
app/middleware/rate_limit.py
============================
Rate limit exception handler and slowapi integration helpers.

The ``RateLimitExceeded`` exception from slowapi is caught here and
converted to a consistent JSON error response.
"""

from __future__ import annotations

from fastapi import Request
from fastapi.responses import JSONResponse
from slowapi.errors import RateLimitExceeded


async def rate_limit_exceeded_handler(
    request: Request,
    exc: RateLimitExceeded,
) -> JSONResponse:
    """
    Handle slowapi ``RateLimitExceeded`` errors.

    Returns a JSON 429 response with a machine-readable error code and
    the ``Retry-After`` header if available.
    """
    retry_after = getattr(exc, "retry_after", None)

    headers: dict[str, str] = {}
    if retry_after is not None:
        headers["Retry-After"] = str(retry_after)

    return JSONResponse(
        status_code=429,
        content={
            "success": False,
            "error": "RATE_LIMIT_EXCEEDED",
            "message": f"Rate limit exceeded: {exc.detail}",
            "details": {},
        },
        headers=headers,
    )
