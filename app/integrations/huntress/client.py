"""
app/integrations/huntress/client.py
=====================================
Huntress API client.

Documentation: https://api.huntress.io/docs

Authentication: Basic auth (API key + secret).
"""

from __future__ import annotations

import base64
from typing import Any

from app.config import settings
from app.core.exceptions import IntegrationNotConfiguredError
from app.integrations.base import BaseIntegrationClient
from app.integrations.huntress.models import HuntressAgent, HuntressIncident, HuntressOrganization


class HuntressClient(BaseIntegrationClient):
    """Async client for the Huntress API v1."""

    name = "huntress"

    def __init__(self) -> None:
        super().__init__()
        if not settings.huntress_api_key:
            raise IntegrationNotConfiguredError("huntress")
        self.base_url = str(settings.huntress_base_url)

    def _build_auth_headers(self) -> dict[str, str]:
        """Build Basic auth header from API key + secret."""
        credentials = f"{settings.huntress_api_key}:{settings.huntress_api_secret}"
        encoded = base64.b64encode(credentials.encode()).decode()
        return {
            "Authorization": f"Basic {encoded}",
            "Content-Type": "application/json",
        }

    async def check_connectivity(self) -> bool:
        """Verify connectivity by listing organizations (lightweight call)."""
        try:
            response = await self._get("/organizations", params={"limit": 1})
            return response.status_code == 200
        except Exception:
            return False

    async def list_organizations(self, *, page: int = 1, limit: int = 50) -> list[HuntressOrganization]:
        """List all Huntress-managed organizations."""
        response = await self._get("/organizations", params={"page": page, "limit": limit})
        data: dict[str, Any] = response.json()
        return [HuntressOrganization.model_validate(o) for o in data.get("organizations", [])]

    async def list_agents(
        self,
        *,
        organization_key: str | None = None,
        page: int = 1,
        limit: int = 50,
    ) -> list[HuntressAgent]:
        """List Huntress agents, optionally filtered by organization."""
        params: dict[str, Any] = {"page": page, "limit": limit}
        if organization_key:
            params["organization_key"] = organization_key
        response = await self._get("/agents", params=params)
        data: dict[str, Any] = response.json()
        return [HuntressAgent.model_validate(a) for a in data.get("agents", [])]

    async def list_incidents(
        self,
        *,
        status: str | None = None,
        page: int = 1,
        limit: int = 50,
    ) -> list[HuntressIncident]:
        """
        List security incidents.

        Args:
            status: Filter by status (open, closed, sent_to_remediation).
            page: Page number.
            limit: Results per page.
        """
        params: dict[str, Any] = {"page": page, "limit": limit}
        if status:
            params["status"] = status
        response = await self._get("/incidents", params=params)
        data: dict[str, Any] = response.json()
        return [HuntressIncident.model_validate(i) for i in data.get("incidents", [])]

    async def get_incident(self, incident_id: int) -> HuntressIncident:
        """Get a specific incident by ID."""
        response = await self._get(f"/incidents/{incident_id}")
        return HuntressIncident.model_validate(response.json())


# ---------------------------------------------------------------------------
# Singleton factory
# ---------------------------------------------------------------------------

_huntress_client: HuntressClient | None = None


async def get_huntress_client() -> HuntressClient:
    """FastAPI dependency factory for HuntressClient."""
    global _huntress_client
    if _huntress_client is None:
        _huntress_client = HuntressClient()
        await _huntress_client.initialize()
    return _huntress_client
