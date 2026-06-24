"""Freshservice service layer.

Wraps the raw Freshservice API client with business logic, audit events,
and error translation. All public methods are fully type-annotated and
emit structured audit records via :class:`~app.services.audit_service.AuditService`.
"""

from __future__ import annotations

import functools
from typing import Any

from app.core.exceptions import IntegrationNotConfiguredError
from app.core.logging import get_logger
from app.integrations.freshservice.client import FreshserviceClient, get_freshservice_client
from app.integrations.freshservice.models import (
    FreshserviceAsset,
    FreshserviceTicket,
    FreshserviceTicketCreate,
)
from app.models.audit import AuditAction, AuditOutcome
from app.services.audit_service import AuditService, get_audit_service

logger = get_logger(__name__)


class FreshserviceService:
    """High-level Freshservice operations with audit logging.

    Args:
        client: Authenticated Freshservice API client.
        audit: Platform audit service for recording events.
    """

    def __init__(self, client: FreshserviceClient, audit: AuditService) -> None:
        self._client = client
        self._audit = audit

    # ------------------------------------------------------------------
    # Ticket operations
    # ------------------------------------------------------------------

    async def create_ticket(
        self,
        payload: FreshserviceTicketCreate,
        *,
        actor: str = "system",
        request_id: str | None = None,
    ) -> FreshserviceTicket:
        """Create a new Freshservice ticket.

        Args:
            payload: Validated ticket creation schema.
            actor: Identity of the caller for audit purposes.
            request_id: Correlation ID to attach to the audit record.

        Returns:
            The newly created :class:`~FreshserviceTicket`.
        """
        log = logger.bind(actor=actor, request_id=request_id, subject=payload.subject)
        log.info("freshservice.ticket.create.attempt")

        try:
            ticket = await self._client.create_ticket(payload)
        except Exception as exc:
            await self._audit.record(
                action=AuditAction.INTEGRATION_REQUEST,
                outcome=AuditOutcome.FAILURE,
                actor=actor,
                resource="freshservice:ticket",
                details={"error": str(exc), "subject": payload.subject},
                request_id=request_id,
            )
            raise

        await self._audit.record(
            action=AuditAction.INTEGRATION_REQUEST,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            resource=f"freshservice:ticket:{ticket.id}",
            details={
                "ticket_id": ticket.id,
                "subject": ticket.subject,
                "status": ticket.status_label,
                "priority": ticket.priority_label,
            },
            request_id=request_id,
        )
        log.info("freshservice.ticket.created", ticket_id=ticket.id)
        return ticket

    async def get_ticket(
        self,
        ticket_id: int,
        *,
        actor: str = "system",
        request_id: str | None = None,
    ) -> FreshserviceTicket:
        """Retrieve a single ticket by ID.

        Args:
            ticket_id: Freshservice numeric ticket identifier.
            actor: Identity of the caller for audit purposes.
            request_id: Correlation ID.

        Returns:
            The :class:`~FreshserviceTicket` matching *ticket_id*.
        """
        log = logger.bind(actor=actor, request_id=request_id, ticket_id=ticket_id)
        log.info("freshservice.ticket.get.attempt")

        try:
            ticket = await self._client.get_ticket(ticket_id)
        except Exception as exc:
            await self._audit.record(
                action=AuditAction.INTEGRATION_REQUEST,
                outcome=AuditOutcome.FAILURE,
                actor=actor,
                resource=f"freshservice:ticket:{ticket_id}",
                details={"error": str(exc)},
                request_id=request_id,
            )
            raise

        await self._audit.record(
            action=AuditAction.INTEGRATION_REQUEST,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            resource=f"freshservice:ticket:{ticket_id}",
            details={"status": ticket.status_label, "priority": ticket.priority_label},
            request_id=request_id,
        )
        return ticket

    async def list_tickets(
        self,
        *,
        page: int = 1,
        per_page: int = 30,
        filter_by: dict[str, Any] | None = None,
        actor: str = "system",
        request_id: str | None = None,
    ) -> list[FreshserviceTicket]:
        """List tickets with optional filtering.

        Args:
            page: 1-based page number.
            per_page: Results per page (max 100 per Freshservice API).
            filter_by: Additional query parameters forwarded to the API.
            actor: Caller identity for audit purposes.
            request_id: Correlation ID.

        Returns:
            List of :class:`~FreshserviceTicket` objects.
        """
        log = logger.bind(actor=actor, request_id=request_id, page=page, per_page=per_page)
        log.info("freshservice.ticket.list.attempt")

        try:
            tickets = await self._client.list_tickets(
                page=page, per_page=per_page, filter_by=filter_by
            )
        except Exception as exc:
            await self._audit.record(
                action=AuditAction.INTEGRATION_REQUEST,
                outcome=AuditOutcome.FAILURE,
                actor=actor,
                resource="freshservice:ticket",
                details={"error": str(exc)},
                request_id=request_id,
            )
            raise

        await self._audit.record(
            action=AuditAction.INTEGRATION_REQUEST,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            resource="freshservice:ticket",
            details={"count": len(tickets), "page": page},
            request_id=request_id,
        )
        return tickets

    async def update_ticket(
        self,
        ticket_id: int,
        updates: dict[str, Any],
        *,
        actor: str = "system",
        request_id: str | None = None,
    ) -> FreshserviceTicket:
        """Update fields on an existing ticket.

        Args:
            ticket_id: Target ticket identifier.
            updates: Dictionary of fields to patch (e.g. ``{"status": 3}``).
            actor: Caller identity for audit purposes.
            request_id: Correlation ID.

        Returns:
            The updated :class:`~FreshserviceTicket`.
        """
        log = logger.bind(actor=actor, request_id=request_id, ticket_id=ticket_id)
        log.info("freshservice.ticket.update.attempt", fields=list(updates.keys()))

        try:
            ticket = await self._client.update_ticket(ticket_id, updates)
        except Exception as exc:
            await self._audit.record(
                action=AuditAction.INTEGRATION_REQUEST,
                outcome=AuditOutcome.FAILURE,
                actor=actor,
                resource=f"freshservice:ticket:{ticket_id}",
                details={"error": str(exc), "fields": list(updates.keys())},
                request_id=request_id,
            )
            raise

        await self._audit.record(
            action=AuditAction.INTEGRATION_REQUEST,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            resource=f"freshservice:ticket:{ticket_id}",
            details={"updated_fields": list(updates.keys()), "status": ticket.status_label},
            request_id=request_id,
        )
        log.info("freshservice.ticket.updated", ticket_id=ticket.id)
        return ticket

    async def add_note(
        self,
        ticket_id: int,
        body: str,
        *,
        private: bool = True,
        actor: str = "system",
        request_id: str | None = None,
    ) -> dict[str, Any]:
        """Append a note (conversation entry) to a ticket.

        Args:
            ticket_id: Target ticket identifier.
            body: Plain-text or HTML note body.
            private: When ``True``, the note is internal (agent-only).
            actor: Caller identity for audit purposes.
            request_id: Correlation ID.

        Returns:
            Raw API response dict for the created conversation entry.
        """
        log = logger.bind(actor=actor, request_id=request_id, ticket_id=ticket_id, private=private)
        log.info("freshservice.ticket.note.attempt")

        try:
            result = await self._client.add_note(ticket_id, body, private=private)
        except Exception as exc:
            await self._audit.record(
                action=AuditAction.INTEGRATION_REQUEST,
                outcome=AuditOutcome.FAILURE,
                actor=actor,
                resource=f"freshservice:ticket:{ticket_id}:note",
                details={"error": str(exc)},
                request_id=request_id,
            )
            raise

        await self._audit.record(
            action=AuditAction.INTEGRATION_REQUEST,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            resource=f"freshservice:ticket:{ticket_id}:note",
            details={"private": private, "body_length": len(body)},
            request_id=request_id,
        )
        log.info("freshservice.ticket.note.added", ticket_id=ticket_id)
        return result

    # ------------------------------------------------------------------
    # Asset operations
    # ------------------------------------------------------------------

    async def list_assets(
        self,
        *,
        page: int = 1,
        per_page: int = 30,
        actor: str = "system",
        request_id: str | None = None,
    ) -> list[FreshserviceAsset]:
        """List CMDB assets from Freshservice.

        Args:
            page: 1-based page number.
            per_page: Results per page.
            actor: Caller identity for audit purposes.
            request_id: Correlation ID.

        Returns:
            List of :class:`~FreshserviceAsset` objects.
        """
        log = logger.bind(actor=actor, request_id=request_id, page=page)
        log.info("freshservice.asset.list.attempt")

        try:
            assets = await self._client.list_assets(page=page, per_page=per_page)
        except Exception as exc:
            await self._audit.record(
                action=AuditAction.INTEGRATION_REQUEST,
                outcome=AuditOutcome.FAILURE,
                actor=actor,
                resource="freshservice:asset",
                details={"error": str(exc)},
                request_id=request_id,
            )
            raise

        await self._audit.record(
            action=AuditAction.INTEGRATION_REQUEST,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            resource="freshservice:asset",
            details={"count": len(assets), "page": page},
            request_id=request_id,
        )
        return assets

    # ------------------------------------------------------------------
    # Convenience / automation helpers
    # ------------------------------------------------------------------

    async def create_security_incident_ticket(
        self,
        title: str,
        description: str,
        *,
        email: str = "soc@example.com",
        priority: int = 2,
        tags: list[str] | None = None,
        actor: str = "system",
        request_id: str | None = None,
    ) -> FreshserviceTicket:
        """Convenience helper: open a pre-formatted security incident ticket.

        This method exists as a single call-site for automated SOC workflows
        so that incident ticket structure is consistent regardless of which
        integration triggers the creation.

        Args:
            title: Brief incident summary used as the ticket subject.
            description: Full incident description (HTML supported).
            email: Requester email address. Defaults to SOC mailbox.
            priority: Freshservice priority (1=Low … 4=Urgent). Default 2=Medium.
            tags: Optional list of string labels to attach.
            actor: Caller identity for audit purposes.
            request_id: Correlation ID.

        Returns:
            The created :class:`~FreshserviceTicket`.
        """
        payload = FreshserviceTicketCreate(
            subject=f"[SECURITY] {title}",
            description=description,
            email=email,
            priority=priority,
            type="Incident",
            tags=tags or ["security", "automated"],
        )
        return await self.create_ticket(payload, actor=actor, request_id=request_id)


# ---------------------------------------------------------------------------
# Singleton factory
# ---------------------------------------------------------------------------

@functools.lru_cache(maxsize=1)
def get_freshservice_service() -> FreshserviceService:
    """Return the application-scoped :class:`FreshserviceService` singleton.

    Raises:
        IntegrationNotConfiguredError: If Freshservice credentials are absent.
    """
    client = get_freshservice_client()
    if client is None:
        raise IntegrationNotConfiguredError("freshservice")
    audit = get_audit_service()
    return FreshserviceService(client=client, audit=audit)
