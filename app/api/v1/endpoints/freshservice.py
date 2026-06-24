"""Freshservice ITSM REST API endpoints.

Exposes ticket lifecycle and CMDB asset operations through the platform API.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Path, Query, status

from app.core.exceptions import IntegrationNotConfiguredError
from app.core.logging import get_logger
from app.dependencies import RequestIdDep
from app.integrations.freshservice.models import FreshserviceAsset, FreshserviceTicket, FreshserviceTicketCreate
from app.integrations.freshservice.service import FreshserviceService, get_freshservice_service
from app.middleware.auth import require_api_key
from app.schemas.common import ErrorResponse, SuccessResponse

logger = get_logger(__name__)
router = APIRouter(dependencies=[Depends(require_api_key)])


def _get_fs_svc() -> FreshserviceService:
    try:
        return get_freshservice_service()
    except IntegrationNotConfiguredError:
        from fastapi import HTTPException

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Freshservice integration is not configured",
        )


FSServiceDep = Annotated[FreshserviceService, Depends(_get_fs_svc)]


# ---------------------------------------------------------------------------
# Tickets
# ---------------------------------------------------------------------------


@router.get(
    "/freshservice/tickets",
    response_model=list[FreshserviceTicket],
    summary="List Freshservice tickets",
    tags=["Freshservice"],
)
async def list_tickets(
    request_id: RequestIdDep,
    fs: FSServiceDep,
    page: Annotated[int, Query(ge=1)] = 1,
    per_page: Annotated[int, Query(ge=1, le=100)] = 30,
) -> list[FreshserviceTicket]:
    """List Freshservice tickets with pagination."""
    return await fs.list_tickets(
        page=page,
        per_page=per_page,
        actor="api",
        request_id=request_id,
    )


@router.get(
    "/freshservice/tickets/{ticket_id}",
    response_model=FreshserviceTicket,
    summary="Get a Freshservice ticket",
    responses={404: {"model": ErrorResponse}},
    tags=["Freshservice"],
)
async def get_ticket(
    ticket_id: Annotated[int, Path(description="Freshservice ticket ID")],
    request_id: RequestIdDep,
    fs: FSServiceDep,
) -> FreshserviceTicket:
    """Retrieve a single Freshservice ticket by ID."""
    return await fs.get_ticket(
        ticket_id=ticket_id,
        actor="api",
        request_id=request_id,
    )


@router.post(
    "/freshservice/tickets",
    response_model=FreshserviceTicket,
    status_code=status.HTTP_201_CREATED,
    summary="Create a Freshservice ticket",
    tags=["Freshservice"],
)
async def create_ticket(
    body: FreshserviceTicketCreate,
    request_id: RequestIdDep,
    fs: FSServiceDep,
) -> FreshserviceTicket:
    """Create a new Freshservice ticket."""
    return await fs.create_ticket(
        payload=body,
        actor="api",
        request_id=request_id,
    )


@router.patch(
    "/freshservice/tickets/{ticket_id}",
    response_model=FreshserviceTicket,
    summary="Update a Freshservice ticket",
    responses={404: {"model": ErrorResponse}},
    tags=["Freshservice"],
)
async def update_ticket(
    ticket_id: Annotated[int, Path(description="Freshservice ticket ID")],
    body: dict[str, Any],
    request_id: RequestIdDep,
    fs: FSServiceDep,
) -> FreshserviceTicket:
    """Partially update a Freshservice ticket.

    Pass any subset of updatable fields in the request body
    (e.g. ``{"status": 3, "priority": 2}``).
    """
    return await fs.update_ticket(
        ticket_id=ticket_id,
        updates=body,
        actor="api",
        request_id=request_id,
    )


@router.post(
    "/freshservice/tickets/{ticket_id}/notes",
    response_model=SuccessResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Add a note to a Freshservice ticket",
    tags=["Freshservice"],
)
async def add_note(
    ticket_id: Annotated[int, Path(description="Freshservice ticket ID")],
    body: dict[str, Any],
    request_id: RequestIdDep,
    fs: FSServiceDep,
) -> SuccessResponse:
    """Append a note to an existing ticket.

    Request body: ``{"body": "<p>Note text</p>", "private": true}``
    """
    note_body: str = body.get("body", "")
    private: bool = body.get("private", True)
    result = await fs.add_note(
        ticket_id=ticket_id,
        body=note_body,
        private=private,
        actor="api",
        request_id=request_id,
    )
    return SuccessResponse(message="Note added", data=result)


# ---------------------------------------------------------------------------
# Security incident convenience endpoint
# ---------------------------------------------------------------------------


@router.post(
    "/freshservice/security-incidents",
    response_model=FreshserviceTicket,
    status_code=status.HTTP_201_CREATED,
    summary="Open a security incident ticket",
    description=(
        "Convenience endpoint that creates a pre-formatted security incident ticket "
        "with consistent structure for SOC workflows."
    ),
    tags=["Freshservice"],
)
async def create_security_incident(
    body: dict[str, Any],
    request_id: RequestIdDep,
    fs: FSServiceDep,
) -> FreshserviceTicket:
    """Open a security incident ticket from automation or SIEM alert forwarding.

    Request body::

        {
            "title": "Suspicious login detected",
            "description": "<p>Details of the incident...</p>",
            "priority": 3,
            "email": "soc@example.com",
            "tags": ["phishing", "automated"]
        }
    """
    return await fs.create_security_incident_ticket(
        title=body.get("title", "Security Incident"),
        description=body.get("description", ""),
        email=body.get("email", "soc@example.com"),
        priority=body.get("priority", 2),
        tags=body.get("tags"),
        actor="api",
        request_id=request_id,
    )


# ---------------------------------------------------------------------------
# Assets
# ---------------------------------------------------------------------------


@router.get(
    "/freshservice/assets",
    response_model=list[FreshserviceAsset],
    summary="List Freshservice CMDB assets",
    tags=["Freshservice"],
)
async def list_assets(
    request_id: RequestIdDep,
    fs: FSServiceDep,
    page: Annotated[int, Query(ge=1)] = 1,
    per_page: Annotated[int, Query(ge=1, le=100)] = 30,
) -> list[FreshserviceAsset]:
    """List CMDB assets from Freshservice."""
    return await fs.list_assets(
        page=page,
        per_page=per_page,
        actor="api",
        request_id=request_id,
    )
