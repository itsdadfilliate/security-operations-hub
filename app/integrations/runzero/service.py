"""
app/integrations/runzero/service.py
=====================================
runZero service layer with audit logging.
"""

from __future__ import annotations

from app.integrations.runzero.client import RunZeroClient, get_runzero_client
from app.integrations.runzero.models import RunZeroAsset, RunZeroScan
from app.models.audit import AuditAction, AuditOutcome
from app.services.audit_service import AuditService, get_audit_service


class RunZeroService:
    """Business logic layer for runZero operations."""

    def __init__(self, client: RunZeroClient, audit: AuditService) -> None:
        self._client = client
        self._audit = audit

    async def list_assets(
        self,
        *,
        search: str | None = None,
        limit: int = 100,
        actor: str = "system",
        request_id: str = "",
    ) -> list[RunZeroAsset]:
        """List assets with audit logging."""
        assets = await self._client.list_assets(search=search, limit=limit)
        await self._audit.record(
            action=AuditAction.RUNZERO_ASSET_QUERIED,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            resource="/org/assets",
            integration="runzero",
            request_id=request_id,
            details={"count": len(assets), "search": search},
        )
        return assets

    async def start_scan(
        self,
        site_id: str,
        targets: str,
        *,
        rate: int = 1000,
        actor: str = "system",
        request_id: str = "",
    ) -> RunZeroScan:
        """Start a scan with audit logging."""
        scan = await self._client.start_scan(site_id, targets=targets, rate=rate)
        await self._audit.record(
            action=AuditAction.RUNZERO_SCAN_STARTED,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            resource=f"/org/scans/{scan.id}",
            integration="runzero",
            request_id=request_id,
            details={"site_id": site_id, "targets": targets, "scan_id": scan.id},
        )
        return scan


async def get_runzero_service() -> RunZeroService:
    """FastAPI dependency factory for RunZeroService."""
    client = await get_runzero_client()
    audit = get_audit_service()
    return RunZeroService(client=client, audit=audit)
