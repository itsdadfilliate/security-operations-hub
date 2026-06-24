"""
app/schemas/webhook.py
======================
API schemas for webhook endpoint request/response bodies.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import Field

from app.models.webhook import WebhookSource, WebhookStatus
from app.schemas.common import APIBaseModel


class WebhookEventResponse(APIBaseModel):
    """Response body returned after accepting a webhook."""

    id: UUID
    source: str
    event_type: str
    event_id: str
    status: str
    received_at: datetime


class WebhookAcknowledge(APIBaseModel):
    """Minimal acknowledgement response (200 OK to vendor)."""

    received: bool = True
    event_id: str
