"""
app/integrations/freshservice/client.py
=========================================
Freshservice ITSM API client.

Documentation: https://api.freshservice.com/

Authentication: API key via Basic auth (key as username, X as password).
"""

from __future__ import annotations

import base64
from typing import Any

from app.config import settings
from app.core.exceptions import IntegrationNotConfiguredError
from app.integrations.base import BaseIntegrationClient
from app.integrations.freshservice.models import (
    FreshserviceAsset,
    FreshserviceTicket,
    FreshserviceTicketCreate,
)


class FreshserviceClient(BaseIntegrationClient):
    """Async client for the Freshservice API v2."""

    name = "freshservice"

    def __init__(self) -> None:
        super().__init__()
        if not settings.freshservice_api_key:
            raise IntegrationNotConfiguredError("freshservice")
        self.base_url = settings.effective_base_url  # type: ignore[attr-defined]

    def _build_auth_headers(self) -> dict[str, str]:
        """Freshservice uses Basic auth: API key as username, 'X' as password."""
        credentials = f"{settings.freshservice_api_key}:X"
        encoded = base64.b64encode(credentials.encode()).decode()
        return {
            "Authorization": f"Basic {encoded}",
            "Content-Type": "application/json",
        }

    async def check_connectivity(self) -> bool:
        """Verify connectivity by fetching one ticket."""
        try:
            response = await self._get("/tickets", params={"per_page": 1})
            return response.status_code == 200
        except Exception:
            return False

    # -------------------------------------------------------------------------
    # Ticket operations
    # -------------------------------------------------------------------------

    async def create_ticket(
        self,
        ticket_data: FreshserviceTicketCreate,
    ) -> FreshserviceTicket:
        """
        Create a new Freshservice incident ticket.

        Args:
            ticket_data: Ticket creation payload (Pydantic model).

        Returns:
            The created ``FreshserviceTicket``.
        """
        payload = ticket_data.model_dump(exclude_none=True, by_alias=True)
        response = await self._post("/tickets", json=payload)
        data: dict[str, Any] = response.json()
        return FreshserviceTicket.model_validate(data.get("ticket", data))

    async def get_ticket(self, ticket_id: int) -> FreshserviceTicket:
        """Retrieve a ticket by ID."""
        response = await self._get(f"/tickets/{ticket_id}")
        data: dict[str, Any] = response.json()
        return FreshserviceTicket.model_validate(data.get("ticket", data))

    async def list_tickets(
        self,
        *,
        page: int = 1,
        per_page: int = 30,
        order_type: str = "desc",
        filter_: str | None = None,
    ) -> list[FreshserviceTicket]:
        """
        List tickets with pagination and optional filtering.

        Args:
            page: Page number (1-indexed).
            per_page: Results per page.
            order_type: Sort order ('asc' or 'desc').
            filter_: Freshservice predefined filter name (e.g. 'new_and_my_open').

        Returns:
            List of ``FreshserviceTicket`` objects.
        """
        params: dict[str, Any] = {
            "page": page,
            "per_page": per_page,
            "order_type": order_type,
        }
        if filter_:
            params["filter"] = filter_

        response = await self._get("/tickets", params=params)
        data: dict[str, Any] = response.json()
        return [FreshserviceTicket.model_validate(t) for t in data.get("tickets", [])]

    async def update_ticket(
        self,
        ticket_id: int,
        updates: dict[str, Any],
    ) -> FreshserviceTicket:
        """
        Update fields on an existing ticket.

        Args:
            ticket_id: Freshservice ticket ID.
            updates: Dictionary of fields to update.

        Returns:
            The updated ``FreshserviceTicket``.
        """
        response = await self._put(f"/tickets/{ticket_id}", json=updates)
        data: dict[str, Any] = response.json()
        return FreshserviceTicket.model_validate(data.get("ticket", data))

    async def add_note(
        self,
        ticket_id: int,
        body: str,
        *,
        private: bool = True,
    ) -> dict[str, Any]:
        """
        Add a note (conversation entry) to a ticket.

        Args:
            ticket_id: Freshservice ticket ID.
            body: Note HTML or plain text body.
            private: If True, the note is private (not visible to requester).

        Returns:
            API response dict.
        """
        payload = {"body": body, "private": private}
        response = await self._post(f"/tickets/{ticket_id}/notes", json=payload)
        return response.json()

    # -------------------------------------------------------------------------
    # Asset operations
    # -------------------------------------------------------------------------

    async def list_assets(
        self,
        *,
        page: int = 1,
        per_page: int = 30,
    ) -> list[FreshserviceAsset]:
        """List configuration items / assets."""
        response = await self._get(
            "/assets",
            params={"page": page, "per_page": per_page},
        )
        data: dict[str, Any] = response.json()
        return [FreshserviceAsset.model_validate(a) for a in data.get("assets", [])]


# ---------------------------------------------------------------------------
# Singleton factory
# ---------------------------------------------------------------------------

_fs_client: FreshserviceClient | None = None


async def get_freshservice_client() -> FreshserviceClient:
    """FastAPI dependency factory for FreshserviceClient."""
    global _fs_client
    if _fs_client is None:
        _fs_client = FreshserviceClient()
        await _fs_client.initialize()
    return _fs_client
