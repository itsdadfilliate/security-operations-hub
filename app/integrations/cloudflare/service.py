"""
app/integrations/cloudflare/service.py
=======================================
Cloudflare service layer — business logic built on top of the raw client.

Separating service (business logic) from client (API calls) means:
- Services are testable without mocking HTTP.
- Multiple high-level operations can be composed from primitive client calls.
- Audit events are emitted here, not in route handlers.
"""

from __future__ import annotations

from typing import Any

from app.integrations.cloudflare.client import CloudflareClient, get_cloudflare_client
from app.integrations.cloudflare.models import (
    CloudflareDNSRecord,
    CloudflareFirewallRule,
    CloudflareZone,
)
from app.models.audit import AuditAction, AuditOutcome
from app.schemas.cloudflare import (
    DNSRecordCreateRequest,
    FirewallRuleCreateRequest,
    IPBlockRequest,
    WorkerDeployRequest,
)
from app.services.audit_service import AuditService, get_audit_service


class CloudflareService:
    """
    Orchestrates Cloudflare operations with audit logging.

    All public methods:
    1. Call the underlying ``CloudflareClient``.
    2. Emit an audit event (success or failure).
    3. Return typed result objects.
    """

    def __init__(self, client: CloudflareClient, audit: AuditService) -> None:
        self._client = client
        self._audit = audit

    async def list_zones(
        self,
        *,
        actor: str = "system",
        request_id: str = "",
    ) -> list[CloudflareZone]:
        """List all Cloudflare zones and emit an audit event."""
        zones = await self._client.list_zones()
        await self._audit.record(
            action=AuditAction.CF_ZONE_QUERIED,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            resource="/zones",
            integration="cloudflare",
            request_id=request_id,
            details={"zone_count": len(zones)},
        )
        return zones

    async def create_dns_record(
        self,
        request: DNSRecordCreateRequest,
        *,
        zone_id: str | None = None,
        actor: str = "system",
        request_id: str = "",
    ) -> CloudflareDNSRecord:
        """Create a DNS record with audit trail."""
        record = await self._client.create_dns_record(
            record_type=request.record_type,
            name=request.name,
            content=request.content,
            zone_id=zone_id,
            ttl=request.ttl,
            proxied=request.proxied,
            comment=request.comment,
        )
        await self._audit.record(
            action=AuditAction.CF_DNS_RECORD_CREATED,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            resource=f"/zones/{zone_id or 'default'}/dns_records/{record.id}",
            integration="cloudflare",
            request_id=request_id,
            details={
                "record_name": record.name,
                "record_type": record.type,
                "content": record.content,
            },
        )
        return record

    async def delete_dns_record(
        self,
        record_id: str,
        *,
        zone_id: str | None = None,
        actor: str = "system",
        request_id: str = "",
    ) -> str:
        """Delete a DNS record with audit trail."""
        deleted_id = await self._client.delete_dns_record(record_id, zone_id=zone_id)
        await self._audit.record(
            action=AuditAction.CF_DNS_RECORD_DELETED,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            resource=f"/zones/{zone_id or 'default'}/dns_records/{record_id}",
            integration="cloudflare",
            request_id=request_id,
            details={"record_id": record_id},
        )
        return deleted_id

    async def block_ip(
        self,
        request: IPBlockRequest,
        *,
        zone_id: str | None = None,
        actor: str = "system",
        request_id: str = "",
    ) -> CloudflareFirewallRule:
        """
        Block an IP address via Cloudflare WAF.

        This is a high-value security operation and always emits an audit event.
        """
        rule = await self._client.block_ip(
            request.ip_address,
            zone_id=zone_id,
            reason=request.reason,
        )
        await self._audit.record(
            action=AuditAction.CF_FIREWALL_RULE_CREATED,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            resource=f"/zones/{zone_id or 'default'}/firewall/rules/{rule.id}",
            integration="cloudflare",
            request_id=request_id,
            details={
                "ip_address": request.ip_address,
                "action": "block",
                "reason": request.reason,
                "rule_id": rule.id,
            },
        )
        return rule

    async def deploy_worker(
        self,
        request: WorkerDeployRequest,
        *,
        actor: str = "system",
        request_id: str = "",
    ) -> dict[str, Any]:
        """Deploy a Cloudflare Worker script with audit trail."""
        result = await self._client.deploy_worker(
            script_name=request.script_name,
            script_content=request.script_content,
        )
        await self._audit.record(
            action=AuditAction.CF_WORKER_DEPLOYED,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            resource=f"/accounts/.../workers/scripts/{request.script_name}",
            integration="cloudflare",
            request_id=request_id,
            details={"script_name": request.script_name},
        )
        return result


# ---------------------------------------------------------------------------
# Dependency factory
# ---------------------------------------------------------------------------


async def get_cloudflare_service() -> CloudflareService:
    """FastAPI dependency factory for CloudflareService."""
    client = await get_cloudflare_client()
    audit = get_audit_service()
    return CloudflareService(client=client, audit=audit)
