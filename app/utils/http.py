"""
app/utils/http.py
=================
Shared async HTTP client factory built on ``httpx``.

All integration clients should obtain their HTTP client through
``get_http_client()`` to ensure consistent timeout, pool, and retry
configuration across the platform.
"""

from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from typing import Any

import httpx

from app.config import settings
from app.core.logging import get_logger

logger = get_logger(__name__)

# Default headers applied to every outbound request
_DEFAULT_HEADERS: dict[str, str] = {
    "User-Agent": f"CyberPlatform/0.1.0 (httpx)",
    "Accept": "application/json",
}


def build_http_client(
    *,
    base_url: str = "",
    headers: dict[str, str] | None = None,
    timeout: float | None = None,
    follow_redirects: bool = True,
) -> httpx.AsyncClient:
    """
    Build a configured ``httpx.AsyncClient``.

    Args:
        base_url: Optional base URL prefix for all requests.
        headers: Additional headers to merge with the platform defaults.
        timeout: Request timeout in seconds; defaults to ``HTTP_TIMEOUT_SECONDS``.
        follow_redirects: Whether to follow 3xx redirects.

    Returns:
        A configured ``httpx.AsyncClient`` instance.
        Caller is responsible for closing it (use as async context manager).
    """
    merged_headers = {**_DEFAULT_HEADERS, **(headers or {})}
    effective_timeout = timeout or settings.http_timeout_seconds

    limits = httpx.Limits(
        max_connections=settings.http_pool_max_connections,
        max_keepalive_connections=settings.http_pool_max_keepalive,
    )

    return httpx.AsyncClient(
        base_url=base_url,
        headers=merged_headers,
        timeout=httpx.Timeout(effective_timeout),
        limits=limits,
        follow_redirects=follow_redirects,
    )


@asynccontextmanager
async def get_http_client(
    *,
    base_url: str = "",
    headers: dict[str, str] | None = None,
    timeout: float | None = None,
) -> AsyncGenerator[httpx.AsyncClient, None]:
    """
    Async context manager that yields a configured HTTP client and closes it.

    Usage:
        async with get_http_client(base_url="https://api.example.com") as client:
            response = await client.get("/endpoint")

    Args:
        base_url: Optional base URL prefix.
        headers: Additional headers.
        timeout: Override default timeout.

    Yields:
        A ready-to-use ``httpx.AsyncClient``.
    """
    client = build_http_client(base_url=base_url, headers=headers, timeout=timeout)
    try:
        yield client
    finally:
        await client.aclose()


def raise_for_integration_error(
    response: httpx.Response,
    integration: str,
) -> None:
    """
    Inspect an httpx response and raise appropriate integration errors.

    This centralizes upstream error mapping so integration clients
    don't duplicate status-code handling logic.

    Args:
        response: The httpx response to inspect.
        integration: Human-readable integration name for error messages.

    Raises:
        IntegrationAuthError: On 401/403 responses.
        IntegrationRateLimitError: On 429 responses.
        IntegrationTimeoutError: If response indicates a timeout.
        IntegrationError: For all other 4xx/5xx responses.
    """
    # Import here to avoid circular imports
    from app.core.exceptions import (
        IntegrationAuthError,
        IntegrationError,
        IntegrationRateLimitError,
    )

    if response.status_code < 400:
        return  # success — nothing to raise

    if response.status_code in (401, 403):
        raise IntegrationAuthError(
            integration,
            f"Authentication rejected by {integration} (HTTP {response.status_code})",
            upstream_status=response.status_code,
        )

    if response.status_code == 429:
        raise IntegrationRateLimitError(
            integration,
            f"{integration} rate limit exceeded.",
            upstream_status=response.status_code,
        )

    # Generic upstream error
    try:
        body = response.json()
    except Exception:
        body = response.text[:500]

    raise IntegrationError(
        integration,
        f"Upstream error from {integration}: HTTP {response.status_code}",
        upstream_status=response.status_code,
        details={"response_body": body},
    )
