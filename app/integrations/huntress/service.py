"""
app/integrations/huntress/service.py
=====================================
Huntress service layer with audit logging.
"""

from __future__ import annotations

from app.integrations.huntress.client import HuntressClient, get_huntress_client
from app.integrations.huntress.models import HuntressAgent, HuntressIncident, HuntressOrganization
from app.models.audit import AuditAction, AuditOutcome
from app.services.audit_service import AuditService, get_audit_service


class HuntressService:
    """Business logic layer for Huntress operations."""

    def __init__(self, client: HuntressClient, audit: AuditService) -> None:
        self._client = client
        self._audit = audit

    async def list_incidents(
        self,
        *,
        status: str | None = None,
        actor: str = "system",
        request_id: str = "",
    ) -> list[HuntressIncident]:
        incidents = await self._client.list_incidents(status=status)
        await self._audit.record(
            action=AuditAction.HUNTRESS_INCIDENT_QUERIED,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            resource="/incidents",
            integration="huntress",
            request_id=request_id,
            details={"count": len(incidents), "status_filter": status},
        )
        return incidents

    async def get_incident(
        self,
        incident_id: int,
        *,
        actor: str = "system",
        request_id: str = "",
    ) -> HuntressIncident:
        incident = await self._client.get_incident(incident_id)
        await self._audit.record(
            action=AuditAction.HUNTRESS_INCIDENT_QUERIED,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            resource=f"/incidents/{incident_id}",
            integration="huntress",
            request_id=request_id,
        )
        return incident

    async def list_agents(
        self,
        *,
        organization_key: str | None = None,
        actor: str = "system",
        request_id: str = "",
    ) -> list[HuntressAgent]:
        agents = await self._client.list_agents(organization_key=organization_key)
        await self._audit.record(
            action=AuditAction.HUNTRESS_AGENT_QUERIED,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            resource="/agents",
            integration="huntress",
            request_id=request_id,
            details={"count": len(agents)},
        )
        return agents


async def get_huntress_service() -> HuntressService:
    """FastAPI dependency factory for HuntressService."""
    client = await get_huntress_client()
    audit = get_audit_service()
    return HuntressService(client=client, audit=audit)
