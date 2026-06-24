"""
app/models/webhook.py
=====================
Domain models for inbound webhook events.

Webhook processing is idempotent: the ``event_id`` field is used to
deduplicate deliveries. Processors must check for duplicate IDs before
acting on an event.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any
from uuid import UUID

from pydantic import Field

from app.models.common import IdentifiedModel, JsonDict


class WebhookSource(StrEnum):
    """Supported webhook sources."""

    CLOUDFLARE = "cloudflare"
    HUNTRESS = "huntress"
    RUNZERO = "runzero"
    FRESHSERVICE = "freshservice"
    MICROSOFT_SENTINEL = "microsoft_sentinel"
    UNKNOWN = "unknown"


class WebhookStatus(StrEnum):
    """Processing lifecycle status."""

    RECEIVED = "received"
    VERIFIED = "verified"
    PROCESSING = "processing"
    PROCESSED = "processed"
    FAILED = "failed"
    DUPLICATE = "duplicate"


class InboundWebhookEvent(IdentifiedModel):
    """
    Represents a received-and-parsed webhook event.

    The ``event_id`` from the source is used for idempotency.  The ``raw``
    field preserves the original payload for auditability.
    """

    source: WebhookSource = Field(description="Which integration sent this webhook")
    event_type: str = Field(description="Vendor-specific event type string")
    event_id: str = Field(
        description="Vendor-supplied unique event/delivery ID for deduplication"
    )
    payload: JsonDict = Field(description="Parsed event payload")
    raw: bytes = Field(default=b"", description="Raw request body (for re-verification)")
    status: WebhookStatus = Field(default=WebhookStatus.RECEIVED)
    retry_count: int = Field(default=0)
    error: str | None = Field(default=None)
