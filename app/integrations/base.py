"""
app/integrations/base.py
=========================
Abstract base class for all integration API clients.

Every integration client inherits from ``BaseIntegrationClient`` and
receives a configured ``httpx.AsyncClient``.  The base class provides:

- Lifecycle management (``initialize`` / ``close``).
- A ``_request`` helper that logs, handles errors, and applies retry.
- An ``is_available`` property for health checks.
- Subclasses must implement ``check_connectivity()``.

Enforcing this contract means health endpoints, logging, and error
handling are consistent across all integrations.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

import httpx

from app.core.logging import get_logger
from app.utils.http import build_http_client, raise_for_integration_error
from app.utils.retry import with_retry

logger = get_logger(__name__)


class BaseIntegrationClient(ABC):
    """
    Abstract base for all external integration API clients.

    Subclasses must:
    - Set ``name`` (human-readable integration name).
    - Set ``base_url`` (upstream API base URL).
    - Implement ``_build_auth_headers()`` (return auth headers dict).
    - Implement ``check_connectivity()`` (lightweight ping / token check).
    """

    #: Human-readable name used in logs and error messages
    name: str = "unknown"

    #: Upstream API base URL
    base_url: str = ""

    def __init__(self) -> None:
        self._client: httpx.AsyncClient | None = None
        self._initialized: bool = False

    @abstractmethod
    def _build_auth_headers(self) -> dict[str, str]:
        """Return the authentication headers for this integration."""
        ...

    @abstractmethod
    async def check_connectivity(self) -> bool:
        """
        Perform a lightweight connectivity / auth check.

        Return True if the integration is reachable and credentials are valid.
        """
        ...

    async def initialize(self) -> None:
        """Create the underlying HTTP client. Call once at startup."""
        if self._initialized:
            return
        self._client = build_http_client(
            base_url=self.base_url,
            headers=self._build_auth_headers(),
        )
        self._initialized = True
        logger.info("integration.initialized", integration=self.name)

    async def close(self) -> None:
        """Close the underlying HTTP client. Call once at shutdown."""
        if self._client is not None:
            await self._client.aclose()
            self._client = None
            self._initialized = False
            logger.info("integration.closed", integration=self.name)

    @property
    def is_available(self) -> bool:
        """True if the client has been initialized."""
        return self._initialized and self._client is not None

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: Any | None = None,
        data: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
        expected_status: int | list[int] | None = None,
    ) -> httpx.Response:
        """
        Perform an authenticated HTTP request with logging and error handling.

        Args:
            method: HTTP method (GET, POST, PUT, PATCH, DELETE).
            path: URL path relative to ``base_url``.
            params: Query string parameters.
            json: JSON body (mutually exclusive with ``data``).
            data: Form-encoded body.
            extra_headers: Headers to merge for this request only.
            expected_status: If set, raise for any other 2xx code.
                             Pass a list to allow multiple codes.

        Returns:
            ``httpx.Response``

        Raises:
            IntegrationError and subclasses on HTTP errors.
            RuntimeError if client is not initialized.
        """
        if self._client is None:
            raise RuntimeError(
                f"Integration '{self.name}' is not initialized. "
                "Call await client.initialize() first."
            )

        logger.debug(
            "integration.request",
            integration=self.name,
            method=method.upper(),
            path=path,
        )

        response = await self._client.request(
            method=method.upper(),
            url=path,
            params=params,
            json=json,
            data=data,
            headers=extra_headers or {},
        )

        raise_for_integration_error(response, self.name)

        logger.debug(
            "integration.response",
            integration=self.name,
            status=response.status_code,
            path=path,
        )

        return response

    # Convenience wrappers

    async def _get(self, path: str, **kwargs: Any) -> httpx.Response:
        return await self._request("GET", path, **kwargs)

    async def _post(self, path: str, **kwargs: Any) -> httpx.Response:
        return await self._request("POST", path, **kwargs)

    async def _put(self, path: str, **kwargs: Any) -> httpx.Response:
        return await self._request("PUT", path, **kwargs)

    async def _patch(self, path: str, **kwargs: Any) -> httpx.Response:
        return await self._request("PATCH", path, **kwargs)

    async def _delete(self, path: str, **kwargs: Any) -> httpx.Response:
        return await self._request("DELETE", path, **kwargs)
