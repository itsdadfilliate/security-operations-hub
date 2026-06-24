"""
app/schemas/audit.py
====================
API schemas for the audit log endpoints.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import Field

from app.models.audit import AuditAction, AuditOutcome
from app.schemas.common import APIBaseModel


class AuditEventResponse(APIBaseModel):
    """Serialized audit event for API responses."""

    id: UUID
    action: str
    outcome: str
    actor: str
    resource: str
    integration: str | None
    ip_address: str
    request_id: str
    details: dict[str, Any]
    error: str | None
    created_at: datetime


class AuditFilterParams(APIBaseModel):
    """Query parameters for filtering audit events."""

    action: AuditAction | None = None
    outcome: AuditOutcome | None = None
    actor: str | None = None
    integration: str | None = None
    from_dt: datetime | None = Field(default=None, alias="from")
    to_dt: datetime | None = Field(default=None, alias="to")
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=50, ge=1, le=200)
