"""
app/integrations/microsoft_graph/service.py
============================================
Microsoft Graph service layer with audit logging.
"""

from __future__ import annotations

from app.integrations.microsoft_graph.client import MicrosoftGraphClient, get_graph_client
from app.integrations.microsoft_graph.models import (
    GraphDevice,
    GraphSecurityAlert,
    GraphUser,
)
from app.models.audit import AuditAction, AuditOutcome
from app.services.audit_service import AuditService, get_audit_service


class MicrosoftGraphService:
    """Business logic layer for Microsoft Graph operations."""

    def __init__(self, client: MicrosoftGraphClient, audit: AuditService) -> None:
        self._client = client
        self._audit = audit

    async def get_user(
        self,
        user_id: str,
        *,
        actor: str = "system",
        request_id: str = "",
    ) -> GraphUser:
        """Retrieve a user with audit logging."""
        user = await self._client.get_user(user_id)
        await self._audit.record(
            action=AuditAction.GRAPH_USER_QUERIED,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            resource=f"/users/{user_id}",
            integration="microsoft_graph",
            request_id=request_id,
            details={"user_id": user_id, "upn": user.user_principal_name},
        )
        return user

    async def list_users(
        self,
        *,
        top: int = 100,
        filter_expr: str | None = None,
        actor: str = "system",
        request_id: str = "",
    ) -> list[GraphUser]:
        """List users with audit logging."""
        users = await self._client.list_users(top=top, filter_expr=filter_expr)
        await self._audit.record(
            action=AuditAction.GRAPH_USER_QUERIED,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            resource="/users",
            integration="microsoft_graph",
            request_id=request_id,
            details={"count": len(users)},
        )
        return users

    async def list_devices(
        self,
        *,
        top: int = 100,
        filter_expr: str | None = None,
        actor: str = "system",
        request_id: str = "",
    ) -> list[GraphDevice]:
        """List devices with audit logging."""
        devices = await self._client.list_devices(top=top, filter_expr=filter_expr)
        await self._audit.record(
            action=AuditAction.GRAPH_DEVICE_QUERIED,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            resource="/devices",
            integration="microsoft_graph",
            request_id=request_id,
            details={"count": len(devices)},
        )
        return devices

    async def list_security_alerts(
        self,
        *,
        top: int = 50,
        severity: str | None = None,
        status: str | None = None,
        actor: str = "system",
        request_id: str = "",
    ) -> list[GraphSecurityAlert]:
        """List security alerts with audit logging."""
        alerts = await self._client.list_security_alerts(
            top=top, severity=severity, status=status
        )
        await self._audit.record(
            action=AuditAction.GRAPH_ALERT_QUERIED,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            resource="/security/alerts_v2",
            integration="microsoft_graph",
            request_id=request_id,
            details={"count": len(alerts), "severity_filter": severity},
        )
        return alerts


async def get_graph_service() -> MicrosoftGraphService:
    """FastAPI dependency factory for MicrosoftGraphService."""
    client = await get_graph_client()
    audit = get_audit_service()
    return MicrosoftGraphService(client=client, audit=audit)
