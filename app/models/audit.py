"""
app/models/audit.py
===================
Domain model for audit log events.

Every significant action in the platform (API call, webhook received,
integration invoked, auth failure, etc.) produces an ``AuditEvent``.
Events are written to structured log output and, optionally, to a
persistent store or SIEM.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any
from uuid import UUID

from pydantic import Field

from app.models.common import IdentifiedModel, JsonDict


class AuditAction(StrEnum):
    """
    Canonical set of audit action verbs.

    Extend this enum as new integration actions are added.
    """

    # Authentication
    AUTH_API_KEY_SUCCESS = "auth.api_key.success"
    AUTH_API_KEY_FAILURE = "auth.api_key.failure"
    AUTH_TOKEN_ISSUED = "auth.token.issued"
    AUTH_TOKEN_VERIFIED = "auth.token.verified"
    AUTH_TOKEN_EXPIRED = "auth.token.expired"
    AUTH_TOKEN_INVALID = "auth.token.invalid"

    # Webhooks
    WEBHOOK_RECEIVED = "webhook.received"
    WEBHOOK_VERIFIED = "webhook.verified"
    WEBHOOK_REJECTED = "webhook.rejected"
    WEBHOOK_PROCESSED = "webhook.processed"
    WEBHOOK_DUPLICATE = "webhook.duplicate"

    # Cloudflare
    CF_ZONE_QUERIED = "cloudflare.zone.queried"
    CF_DNS_RECORD_CREATED = "cloudflare.dns.created"
    CF_DNS_RECORD_UPDATED = "cloudflare.dns.updated"
    CF_DNS_RECORD_DELETED = "cloudflare.dns.deleted"
    CF_FIREWALL_RULE_CREATED = "cloudflare.firewall.created"
    CF_WORKER_DEPLOYED = "cloudflare.worker.deployed"

    # Microsoft Graph
    GRAPH_USER_QUERIED = "graph.user.queried"
    GRAPH_DEVICE_QUERIED = "graph.device.queried"
    GRAPH_ALERT_QUERIED = "graph.alert.queried"

    # Huntress
    HUNTRESS_INCIDENT_QUERIED = "huntress.incident.queried"
    HUNTRESS_AGENT_QUERIED = "huntress.agent.queried"

    # runZero
    RUNZERO_ASSET_QUERIED = "runzero.asset.queried"
    RUNZERO_SCAN_STARTED = "runzero.scan.started"

    # Freshservice
    FRESHSERVICE_TICKET_CREATED = "freshservice.ticket.created"
    FRESHSERVICE_TICKET_UPDATED = "freshservice.ticket.updated"
    FRESHSERVICE_TICKET_QUERIED = "freshservice.ticket.queried"

    # Generic
    INTEGRATION_ERROR = "integration.error"
    RATE_LIMIT_HIT = "security.rate_limit.hit"
    UNAUTHORIZED_ACCESS = "security.unauthorized"


class AuditOutcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    WARNING = "warning"


class AuditEvent(IdentifiedModel):
    """
    Immutable record of a platform action.

    Every field should be populated at event creation time.
    ``AuditEvent`` instances are never mutated after creation.
    """

    action: AuditAction = Field(description="Canonical action identifier")
    outcome: AuditOutcome = Field(description="Whether the action succeeded")
    actor: str = Field(description="Identity of the actor (API key prefix, service name, etc.)")
    resource: str = Field(default="", description="The resource acted upon (URL, object ID, etc.)")
    integration: str | None = Field(
        default=None, description="Integration name (cloudflare, graph, etc.)"
    )
    ip_address: str = Field(default="", description="Client IP address")
    request_id: str = Field(default="", description="Correlation request ID")
    details: JsonDict = Field(default_factory=dict, description="Additional context (never secrets)")
    error: str | None = Field(default=None, description="Error message if outcome is FAILURE")

    model_config = {"frozen": True}
