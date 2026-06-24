"""
app/services/webhook_service.py
================================
Webhook processing service — verifies, deduplicates, and dispatches
inbound webhook events from all supported sources.

Idempotency guarantee:
    Each event is keyed by ``(source, event_id)``.  If the same event_id
    has been seen before, processing is skipped and ``DUPLICATE`` status
    is returned without error.  In production, use a distributed cache
    (Redis) or database table for the deduplication store.

Extensibility:
    Add a new source by implementing a handler in ``_handlers`` and a
    matching case in ``_dispatch()``.  No other code needs to change.
"""

from __future__ import annotations

import hashlib
from typing import Any
from uuid import uuid4

from app.core.exceptions import DuplicateEventError, WebhookSignatureError
from app.core.logging import get_logger
from app.core.security import verify_webhook_signature
from app.models.audit import AuditAction, AuditOutcome
from app.models.webhook import InboundWebhookEvent, WebhookSource, WebhookStatus

logger = get_logger(__name__)


class WebhookService:
    """
    Validates, deduplicates, and processes inbound webhook events.

    The in-memory deduplication store (``_seen_event_ids``) is suitable for
    single-instance deployments.  Replace with Redis ``SETNX`` or a
    database unique constraint for multi-instance / persistent deduplication.
    """

    def __init__(self) -> None:
        # In-memory dedup store: (source, event_id) -> True
        # Replace with Redis or DB for production multi-node deployments
        self._seen_event_ids: dict[str, bool] = {}

    # -------------------------------------------------------------------------
    # Signature verification helpers (per vendor)
    # -------------------------------------------------------------------------

    def verify_cloudflare_signature(
        self,
        payload: bytes,
        signature: str,
        timestamp: str,
        secret: str,
    ) -> None:
        """Verify a Cloudflare webhook HMAC-SHA256 signature."""
        verify_webhook_signature(
            payload,
            signature,
            secret,
            timestamp_header=timestamp,
        )

    def verify_huntress_signature(
        self,
        payload: bytes,
        signature: str,
        secret: str,
    ) -> None:
        """Verify a Huntress webhook HMAC-SHA256 signature."""
        verify_webhook_signature(payload, signature, secret)

    def verify_runzero_signature(
        self,
        payload: bytes,
        signature: str,
        secret: str,
    ) -> None:
        """Verify a runZero webhook HMAC-SHA256 signature."""
        verify_webhook_signature(payload, signature, secret)

    def verify_freshservice_signature(
        self,
        payload: bytes,
        signature: str,
        secret: str,
    ) -> None:
        """Verify a Freshservice webhook HMAC-SHA256 signature."""
        verify_webhook_signature(payload, signature, secret)

    # -------------------------------------------------------------------------
    # Deduplication
    # -------------------------------------------------------------------------

    def _dedup_key(self, source: WebhookSource, event_id: str) -> str:
        raw = f"{source}:{event_id}"
        return hashlib.sha256(raw.encode()).hexdigest()

    def is_duplicate(self, source: WebhookSource, event_id: str) -> bool:
        """Return True if this (source, event_id) pair has been seen before."""
        key = self._dedup_key(source, event_id)
        return key in self._seen_event_ids

    def mark_seen(self, source: WebhookSource, event_id: str) -> None:
        """Record that this (source, event_id) has been processed."""
        key = self._dedup_key(source, event_id)
        self._seen_event_ids[key] = True

    # -------------------------------------------------------------------------
    # Event construction
    # -------------------------------------------------------------------------

    def build_event(
        self,
        source: WebhookSource,
        event_type: str,
        event_id: str,
        payload: dict[str, Any],
        raw: bytes,
    ) -> InboundWebhookEvent:
        """Construct an ``InboundWebhookEvent`` from parsed request data."""
        return InboundWebhookEvent(
            source=source,
            event_type=event_type,
            event_id=event_id or str(uuid4()),
            payload=payload,
            raw=raw,
            status=WebhookStatus.RECEIVED,
        )

    # -------------------------------------------------------------------------
    # Processing pipeline
    # -------------------------------------------------------------------------

    async def process(
        self,
        event: InboundWebhookEvent,
        *,
        actor: str = "webhook",
        request_id: str = "",
    ) -> InboundWebhookEvent:
        """
        Run the full webhook processing pipeline.

        Steps:
            1. Deduplication check.
            2. Dispatch to source-specific handler.
            3. Mark event as seen.
            4. Emit audit event.

        Args:
            event: The constructed ``InboundWebhookEvent``.
            actor: Identity string for audit logging.
            request_id: Request correlation ID.

        Returns:
            The event with updated status.
        """
        from app.services.audit_service import get_audit_service

        audit = get_audit_service()

        # Step 1: Deduplication
        if self.is_duplicate(event.source, event.event_id):
            logger.warning(
                "webhook.duplicate",
                source=event.source,
                event_id=event.event_id,
                request_id=request_id,
            )
            await audit.record(
                action=AuditAction.WEBHOOK_DUPLICATE,
                outcome=AuditOutcome.WARNING,
                actor=actor,
                resource=f"webhook/{event.source}/{event.event_id}",
                integration=event.source,
                request_id=request_id,
            )
            # Return without re-processing — idempotent by design
            return event.model_copy(update={"status": WebhookStatus.DUPLICATE})

        # Step 2: Dispatch to handler
        try:
            processed_event = await self._dispatch(event)
        except Exception as exc:
            logger.error(
                "webhook.processing_error",
                source=event.source,
                event_type=event.event_type,
                error=str(exc),
                request_id=request_id,
            )
            await audit.record(
                action=AuditAction.WEBHOOK_RECEIVED,
                outcome=AuditOutcome.FAILURE,
                actor=actor,
                resource=f"webhook/{event.source}/{event.event_id}",
                integration=event.source,
                request_id=request_id,
                error=str(exc),
            )
            return event.model_copy(update={"status": WebhookStatus.FAILED, "error": str(exc)})

        # Step 3: Mark as seen after successful processing
        self.mark_seen(event.source, event.event_id)

        # Step 4: Audit success
        await audit.record(
            action=AuditAction.WEBHOOK_PROCESSED,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            resource=f"webhook/{event.source}/{event.event_id}",
            integration=event.source,
            request_id=request_id,
            details={"event_type": event.event_type},
        )

        return processed_event

    async def _dispatch(self, event: InboundWebhookEvent) -> InboundWebhookEvent:
        """Route event to the correct source handler."""
        match event.source:
            case WebhookSource.CLOUDFLARE:
                return await self._handle_cloudflare(event)
            case WebhookSource.HUNTRESS:
                return await self._handle_huntress(event)
            case WebhookSource.RUNZERO:
                return await self._handle_runzero(event)
            case WebhookSource.FRESHSERVICE:
                return await self._handle_freshservice(event)
            case _:
                logger.info("webhook.no_handler", source=event.source)
                return event.model_copy(update={"status": WebhookStatus.PROCESSED})

    # -------------------------------------------------------------------------
    # Source-specific handlers
    # -------------------------------------------------------------------------

    async def _handle_cloudflare(
        self, event: InboundWebhookEvent
    ) -> InboundWebhookEvent:
        """
        Handle Cloudflare webhook events.

        Common event types:
        - ``zone.settings_changed``
        - ``dns.record.created``
        - ``waf.rule.triggered``

        Extend this method to trigger automated responses.
        """
        logger.info(
            "webhook.cloudflare.received",
            event_type=event.event_type,
            event_id=event.event_id,
        )
        # TODO: implement Cloudflare-specific automation logic here
        # Example: if event.event_type == "waf.rule.triggered": block_ip(...)
        return event.model_copy(update={"status": WebhookStatus.PROCESSED})

    async def _handle_huntress(
        self, event: InboundWebhookEvent
    ) -> InboundWebhookEvent:
        """
        Handle Huntress webhook events (incidents, agent status, etc.).

        Common event types:
        - ``incident.created``
        - ``incident.updated``
        - ``footholds_found``

        Extend to auto-create Freshservice tickets, alert SIEM, etc.
        """
        logger.info(
            "webhook.huntress.received",
            event_type=event.event_type,
            event_id=event.event_id,
        )
        # TODO: implement Huntress automation
        # Example: auto-create Freshservice incident ticket
        return event.model_copy(update={"status": WebhookStatus.PROCESSED})

    async def _handle_runzero(
        self, event: InboundWebhookEvent
    ) -> InboundWebhookEvent:
        """
        Handle runZero webhook events (new assets, scan complete, etc.).

        Common event types:
        - ``scan.complete``
        - ``asset.new``
        - ``asset.changed``
        """
        logger.info(
            "webhook.runzero.received",
            event_type=event.event_type,
            event_id=event.event_id,
        )
        # TODO: implement runZero automation
        return event.model_copy(update={"status": WebhookStatus.PROCESSED})

    async def _handle_freshservice(
        self, event: InboundWebhookEvent
    ) -> InboundWebhookEvent:
        """
        Handle Freshservice webhook events (ticket created/updated, etc.).
        """
        logger.info(
            "webhook.freshservice.received",
            event_type=event.event_type,
            event_id=event.event_id,
        )
        # TODO: implement Freshservice automation
        return event.model_copy(update={"status": WebhookStatus.PROCESSED})


# ---------------------------------------------------------------------------
# Singleton / DI factory
# ---------------------------------------------------------------------------

_webhook_service: WebhookService | None = None


def get_webhook_service() -> WebhookService:
    """Return the singleton WebhookService for dependency injection."""
    global _webhook_service
    if _webhook_service is None:
        _webhook_service = WebhookService()
    return _webhook_service
