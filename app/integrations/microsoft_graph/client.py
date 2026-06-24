"""
app/integrations/microsoft_graph/client.py
==========================================
Microsoft Graph API client with OAuth 2.0 Client Credentials flow.

Documentation: https://learn.microsoft.com/en-us/graph/use-the-api

Authentication: Azure AD application (client_id + client_secret) via
OAuth 2.0 Client Credentials — no user interaction required.
Tokens are cached in-process and refreshed automatically when expired.

Required Azure AD app permissions (application, not delegated):
- User.Read.All              — read user profiles
- Device.Read.All            — read device information
- SecurityEvents.Read.All    — read security alerts
- AuditLog.Read.All          — read sign-in and audit logs
"""

from __future__ import annotations

import time
from typing import Any

from app.config import settings
from app.core.exceptions import (
    IntegrationAuthError,
    IntegrationNotConfiguredError,
)
from app.core.logging import get_logger
from app.integrations.base import BaseIntegrationClient
from app.integrations.microsoft_graph.models import (
    GraphDevice,
    GraphSecurityAlert,
    GraphUser,
)
from app.utils.http import build_http_client

logger = get_logger(__name__)


class MicrosoftGraphClient(BaseIntegrationClient):
    """
    Async client for the Microsoft Graph API.

    Handles OAuth 2.0 Client Credentials token acquisition and renewal.
    Tokens are stored in-memory; in a multi-worker deployment, use a
    shared token cache (Redis) to avoid redundant token fetches.
    """

    name = "microsoft_graph"

    def __init__(self) -> None:
        super().__init__()
        if not settings.is_configured:  # type: ignore[attr-defined]
            if not settings.azure_tenant_id:
                raise IntegrationNotConfiguredError("microsoft_graph")
        self.base_url = str(settings.graph_base_url)
        self._access_token: str = ""
        self._token_expires_at: float = 0.0

    def _build_auth_headers(self) -> dict[str, str]:
        # Auth headers are set dynamically per-request (see _request override)
        return {"Content-Type": "application/json"}

    async def _get_access_token(self) -> str:
        """
        Acquire or return a cached OAuth 2.0 Client Credentials token.

        Fetches a new token if none exists or the existing one expires
        within 60 seconds (buffer to avoid clock skew issues).

        Returns:
            Valid access token string.

        Raises:
            IntegrationAuthError: If the token request fails.
        """
        if self._access_token and time.time() < (self._token_expires_at - 60):
            return self._access_token

        token_url = (
            f"https://login.microsoftonline.com/{settings.azure_tenant_id}/oauth2/v2.0/token"
        )

        payload = {
            "grant_type": "client_credentials",
            "client_id": settings.azure_client_id,
            "client_secret": settings.azure_client_secret,
            "scope": settings.graph_scopes,
        }

        async with build_http_client() as http:
            response = await http.post(token_url, data=payload)

        if response.status_code != 200:
            raise IntegrationAuthError(
                "microsoft_graph",
                f"Token acquisition failed (HTTP {response.status_code})",
                upstream_status=response.status_code,
            )

        token_data: dict[str, Any] = response.json()
        self._access_token = token_data["access_token"]
        expires_in: int = token_data.get("expires_in", 3600)
        self._token_expires_at = time.time() + expires_in

        logger.info("graph.token_acquired", expires_in=expires_in)
        return self._access_token

    async def _request(self, method: str, path: str, **kwargs: Any) -> Any:  # noqa: ANN401
        """Override to inject a fresh Bearer token on every request."""
        token = await self._get_access_token()
        extra_headers = kwargs.pop("extra_headers", {})
        extra_headers["Authorization"] = f"Bearer {token}"
        return await super()._request(method, path, extra_headers=extra_headers, **kwargs)

    async def check_connectivity(self) -> bool:
        """Verify Graph connectivity by fetching the organization."""
        try:
            response = await self._get("/organization")
            return response.status_code == 200
        except Exception:
            return False

    # -------------------------------------------------------------------------
    # User operations
    # -------------------------------------------------------------------------

    async def get_user(self, user_id: str) -> GraphUser:
        """
        Retrieve a user by ID or UPN.

        Args:
            user_id: Azure AD Object ID or User Principal Name.

        Returns:
            ``GraphUser`` model.
        """
        response = await self._get(
            f"/users/{user_id}",
            params={
                "$select": (
                    "id,displayName,userPrincipalName,mail,accountEnabled,"
                    "assignedLicenses,jobTitle,department,lastPasswordChangeDateTime"
                )
            },
        )
        return GraphUser.model_validate(response.json())

    async def list_users(
        self,
        *,
        top: int = 100,
        filter_expr: str | None = None,
    ) -> list[GraphUser]:
        """
        List users with optional OData filtering.

        Args:
            top: Maximum number of results (Graph max: 999).
            filter_expr: OData $filter expression.

        Returns:
            List of ``GraphUser`` objects.
        """
        params: dict[str, Any] = {
            "$top": top,
            "$select": "id,displayName,userPrincipalName,mail,accountEnabled,jobTitle",
        }
        if filter_expr:
            params["$filter"] = filter_expr

        response = await self._get("/users", params=params)
        data: dict[str, Any] = response.json()
        return [GraphUser.model_validate(u) for u in data.get("value", [])]

    # -------------------------------------------------------------------------
    # Device operations
    # -------------------------------------------------------------------------

    async def list_devices(
        self,
        *,
        top: int = 100,
        filter_expr: str | None = None,
    ) -> list[GraphDevice]:
        """
        List Azure AD registered/joined devices.

        Args:
            top: Max results.
            filter_expr: OData $filter.

        Returns:
            List of ``GraphDevice`` objects.
        """
        params: dict[str, Any] = {
            "$top": top,
            "$select": (
                "id,displayName,operatingSystem,operatingSystemVersion,"
                "isCompliant,isManaged,trustType,registrationDateTime"
            ),
        }
        if filter_expr:
            params["$filter"] = filter_expr

        response = await self._get("/devices", params=params)
        data: dict[str, Any] = response.json()
        return [GraphDevice.model_validate(d) for d in data.get("value", [])]

    # -------------------------------------------------------------------------
    # Security alerts
    # -------------------------------------------------------------------------

    async def list_security_alerts(
        self,
        *,
        top: int = 50,
        severity: str | None = None,
        status: str | None = None,
    ) -> list[GraphSecurityAlert]:
        """
        List security alerts from Microsoft Defender / Sentinel.

        Args:
            top: Max results.
            severity: Filter by severity (high, medium, low, informational).
            status: Filter by status (new, inProgress, resolved).

        Returns:
            List of ``GraphSecurityAlert`` objects.
        """
        params: dict[str, Any] = {"$top": top}
        filters: list[str] = []
        if severity:
            filters.append(f"severity eq '{severity}'")
        if status:
            filters.append(f"status eq '{status}'")
        if filters:
            params["$filter"] = " and ".join(filters)

        response = await self._get("/security/alerts_v2", params=params)
        data: dict[str, Any] = response.json()
        return [GraphSecurityAlert.model_validate(a) for a in data.get("value", [])]


# ---------------------------------------------------------------------------
# Singleton factory
# ---------------------------------------------------------------------------

_graph_client: MicrosoftGraphClient | None = None


async def get_graph_client() -> MicrosoftGraphClient:
    """FastAPI dependency factory for MicrosoftGraphClient."""
    global _graph_client
    if _graph_client is None:
        _graph_client = MicrosoftGraphClient()
        await _graph_client.initialize()
    return _graph_client
