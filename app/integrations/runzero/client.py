"""
app/integrations/runzero/client.py
====================================
runZero (formerly Rumble) API client.

Documentation: https://www.runzero.com/docs/api/

Authentication: API token in Authorization header.
"""

from __future__ import annotations

from typing import Any

from app.config import settings
from app.core.exceptions import IntegrationNotConfiguredError
from app.integrations.base import BaseIntegrationClient
from app.integrations.runzero.models import RunZeroAsset, RunZeroScan, RunZeroSite


class RunZeroClient(BaseIntegrationClient):
    """Async client for the runZero API."""

    name = "runzero"

    def __init__(self) -> None:
        super().__init__()
        if not settings.runzero_api_token:
            raise IntegrationNotConfiguredError("runzero")
        self.base_url = str(settings.runzero_base_url)
        self.org_id = settings.runzero_org_id

    def _build_auth_headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {settings.runzero_api_token}",
            "Content-Type": "application/json",
        }

    async def check_connectivity(self) -> bool:
        """Verify connectivity by fetching organization info."""
        try:
            response = await self._get("/org/assets", params={"_limit": 1})
            return response.status_code == 200
        except Exception:
            return False

    async def list_assets(
        self,
        *,
        search: str | None = None,
        fields: str = "id,addresses,names,os,hw,type,first_seen,last_seen",
        limit: int = 100,
        offset: int = 0,
    ) -> list[RunZeroAsset]:
        """
        Search and list network assets discovered by runZero.

        Args:
            search: runZero search query (e.g. "os:Windows protocol:rdp").
            fields: Comma-separated list of fields to return.
            limit: Max results.
            offset: Pagination offset.

        Returns:
            List of ``RunZeroAsset`` objects.
        """
        params: dict[str, Any] = {
            "_limit": limit,
            "_offset": offset,
            "_fields": fields,
        }
        if search:
            params["search"] = search

        response = await self._get("/org/assets", params=params)
        data: list[dict[str, Any]] = response.json()
        return [RunZeroAsset.model_validate(a) for a in (data if isinstance(data, list) else [])]

    async def get_asset(self, asset_id: str) -> RunZeroAsset:
        """Retrieve a specific asset by ID."""
        response = await self._get(f"/org/assets/{asset_id}")
        return RunZeroAsset.model_validate(response.json())

    async def list_sites(self) -> list[RunZeroSite]:
        """List all scan sites."""
        response = await self._get("/org/sites")
        data: list[dict[str, Any]] = response.json()
        return [RunZeroSite.model_validate(s) for s in (data if isinstance(data, list) else [])]

    async def list_scans(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> list[RunZeroScan]:
        """List recent scans."""
        response = await self._get(
            "/org/scans",
            params={"_limit": limit, "_offset": offset},
        )
        data: list[dict[str, Any]] = response.json()
        return [RunZeroScan.model_validate(s) for s in (data if isinstance(data, list) else [])]

    async def start_scan(
        self,
        site_id: str,
        *,
        targets: str = "192.168.0.0/16",
        rate: int = 1000,
    ) -> RunZeroScan:
        """
        Start an ad-hoc network scan.

        Args:
            site_id: The site to scan from.
            targets: CIDR range or comma-separated targets.
            rate: Packets per second.

        Returns:
            The queued ``RunZeroScan`` object.
        """
        payload = {
            "site_id": site_id,
            "targets": targets,
            "rate": rate,
        }
        response = await self._post("/org/scans", json=payload)
        return RunZeroScan.model_validate(response.json())


# ---------------------------------------------------------------------------
# Singleton factory
# ---------------------------------------------------------------------------

_runzero_client: RunZeroClient | None = None


async def get_runzero_client() -> RunZeroClient:
    """FastAPI dependency factory for RunZeroClient."""
    global _runzero_client
    if _runzero_client is None:
        _runzero_client = RunZeroClient()
        await _runzero_client.initialize()
    return _runzero_client
