"""
app/services/audit_service.py
==============================
Audit event service — records, stores, and optionally ships audit events.

Design principles:
- Writing an audit event must never fail silently.
- The service is the single place to add new audit sinks (file, DB, SIEM).
- ``record()`` is the only public method callers need.

Usage:
    from app.services.audit_service import AuditService, get_audit_service

    audit = get_audit_service()
    await audit.record(
        action=AuditAction.CF_DNS_RECORD_CREATED,
        outcome=AuditOutcome.SUCCESS,
        actor="apikey:cp_abc123",
        resource="/zones/abc/dns_records",
        integration="cloudflare",
    )
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from app.config import settings
from app.core.logging import get_logger
from app.models.audit import AuditAction, AuditEvent, AuditOutcome

logger = get_logger(__name__)


class AuditService:
    """
    Records audit events to one or more configured sinks.

    Current sinks:
    - Structured log (always active when audit_log_enabled=True)
    - SIEM HTTP Event Collector (when audit_log_to_siem=True)

    Future sinks can be added by implementing ``_emit_*`` methods and
    calling them inside ``record()``.
    """

    def __init__(self) -> None:
        self._enabled = settings.audit_log_enabled
        self._to_siem = settings.audit_log_to_siem

    async def record(
        self,
        action: AuditAction,
        outcome: AuditOutcome,
        actor: str,
        *,
        resource: str = "",
        integration: str | None = None,
        ip_address: str = "",
        request_id: str = "",
        details: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> AuditEvent:
        """
        Create and emit an audit event.

        Args:
            action: The action being recorded (from ``AuditAction`` enum).
            outcome: Whether the action succeeded or failed.
            actor: Identity of the actor (API key prefix, service name, etc.).
            resource: The resource affected (URL, object ID, etc.).
            integration: Name of the integration involved (if any).
            ip_address: Client IP address.
            request_id: Correlation ID from the request context.
            details: Arbitrary additional context (must not contain secrets).
            error: Error message string if outcome is FAILURE.

        Returns:
            The created ``AuditEvent`` instance.
        """
        if not self._enabled:
            return _noop_event(action, outcome, actor)

        event = AuditEvent(
            action=action,
            outcome=outcome,
            actor=actor,
            resource=resource,
            integration=integration,
            ip_address=ip_address,
            request_id=request_id,
            details=details or {},
            error=error,
        )

        await self._emit_structured_log(event)

        if self._to_siem:
            await self._emit_siem(event)

        return event

    async def _emit_structured_log(self, event: AuditEvent) -> None:
        """Emit the audit event via the structured logger."""
        log_method = logger.info if event.outcome == AuditOutcome.SUCCESS else logger.warning
        log_method(
            "audit.event",
            audit_id=str(event.id),
            action=event.action,
            outcome=event.outcome,
            actor=event.actor,
            resource=event.resource,
            integration=event.integration,
            ip_address=event.ip_address,
            request_id=event.request_id,
            error=event.error,
            **event.details,
        )

    async def _emit_siem(self, event: AuditEvent) -> None:
        """
        Ship audit event to a SIEM via HTTP Event Collector (Splunk-compatible).

        This method is a placeholder; extend with real SIEM client logic.
        Replace with your organization's SIEM SDK or HTTP client as needed.
        """
        if not settings.siem_hec_url or not settings.siem_hec_token:
            logger.warning("audit.siem.not_configured")
            return

        # Lazy import to avoid circular dependencies and optional dependency cost
        from app.utils.http import build_http_client

        payload = {
            "time": event.created_at.timestamp(),
            "host": settings.app_name,
            "source": "cyberplatform",
            "sourcetype": "_json",
            "index": settings.siem_index,
            "event": {
                "id": str(event.id),
                "action": event.action,
                "outcome": event.outcome,
                "actor": event.actor,
                "resource": event.resource,
                "integration": event.integration,
                "ip_address": event.ip_address,
                "request_id": event.request_id,
                "details": event.details,
                "error": event.error,
                "timestamp": event.created_at.isoformat(),
            },
        }

        async with build_http_client(
            headers={"Authorization": f"Splunk {settings.siem_hec_token}"}
        ) as client:
            try:
                response = await client.post(settings.siem_hec_url, json=payload)
                if response.status_code not in (200, 201):
                    logger.error(
                        "audit.siem.delivery_failed",
                        status=response.status_code,
                        body=response.text[:200],
                    )
            except Exception as exc:
                logger.error("audit.siem.exception", error=str(exc))


def _noop_event(
    action: AuditAction,
    outcome: AuditOutcome,
    actor: str,
) -> AuditEvent:
    """Return a minimal AuditEvent without recording it (used when disabled)."""
    return AuditEvent(
        action=action,
        outcome=outcome,
        actor=actor,
    )


# ---------------------------------------------------------------------------
# Dependency-injection factory
# ---------------------------------------------------------------------------

_audit_service: AuditService | None = None


def get_audit_service() -> AuditService:
    """
    Return the singleton AuditService instance.

    Used as a FastAPI dependency via ``Depends(get_audit_service)``.
    """
    global _audit_service
    if _audit_service is None:
        _audit_service = AuditService()
    return _audit_service
