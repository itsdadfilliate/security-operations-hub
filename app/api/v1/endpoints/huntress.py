"""Huntress EDR REST API endpoints.

Exposes Huntress incident, agent, and organization data through the platform.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Path, Query, status

from app.core.exceptions import IntegrationNotConfiguredError
from app.core.logging import get_logger
from app.dependencies import RequestIdDep
from app.integrations.huntress.models import HuntressAgent, HuntressIncident, HuntressOrganization
from app.integrations.huntress.service import HuntressService, get_huntress_service
from app.middleware.auth import require_api_key
from app.schemas.common import ErrorResponse

logger = get_logger(__name__)
router = APIRouter(dependencies=[Depends(require_api_key)])


def _get_huntress_svc() -> HuntressService:
    try:
        return get_huntress_service()
    except IntegrationNotConfiguredError:
        from fastapi import HTTPException

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Huntress integration is not configured",
        )


HuntressServiceDep = Annotated[HuntressService, Depends(_get_huntress_svc)]


# ---------------------------------------------------------------------------
# Incidents
# ---------------------------------------------------------------------------


@router.get(
    "/huntress/incidents",
    response_model=list[HuntressIncident],
    summary="List Huntress incidents",
    description="Returns all Huntress incident reports, optionally filtered by status.",
    tags=["Huntress"],
)
async def list_incidents(
    request_id: RequestIdDep,
    huntress: HuntressServiceDep,
    status_filter: Annotated[
        str | None,
        Query(alias="status", description="Filter by status: open | closed | in_progress"),
    ] = None,
    page: Annotated[int, Query(ge=1)] = 1,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> list[HuntressIncident]:
    """List Huntress incident reports."""
    return await huntress.list_incidents(
        status_filter=status_filter,
        page=page,
        limit=limit,
        actor="api",
        request_id=request_id,
    )


@router.get(
    "/huntress/incidents/{incident_id}",
    response_model=HuntressIncident,
    summary="Get a Huntress incident",
    responses={404: {"model": ErrorResponse}},
    tags=["Huntress"],
)
async def get_incident(
    incident_id: Annotated[int, Path(description="Huntress incident ID")],
    request_id: RequestIdDep,
    huntress: HuntressServiceDep,
) -> HuntressIncident:
    """Retrieve a single Huntress incident by ID."""
    return await huntress.get_incident(
        incident_id=incident_id,
        actor="api",
        request_id=request_id,
    )


# ---------------------------------------------------------------------------
# Agents
# ---------------------------------------------------------------------------


@router.get(
    "/huntress/agents",
    response_model=list[HuntressAgent],
    summary="List Huntress agents",
    description="Returns all enrolled Huntress agents (endpoints) across organizations.",
    tags=["Huntress"],
)
async def list_agents(
    request_id: RequestIdDep,
    huntress: HuntressServiceDep,
    organization_id: Annotated[
        int | None,
        Query(description="Filter agents by organization ID"),
    ] = None,
    page: Annotated[int, Query(ge=1)] = 1,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> list[HuntressAgent]:
    """List Huntress agent endpoints."""
    return await huntress.list_agents(
        organization_id=organization_id,
        page=page,
        limit=limit,
        actor="api",
        request_id=request_id,
    )


# ---------------------------------------------------------------------------
# Organizations
# ---------------------------------------------------------------------------


@router.get(
    "/huntress/organizations",
    response_model=list[HuntressOrganization],
    summary="List Huntress organizations",
    tags=["Huntress"],
)
async def list_organizations(
    request_id: RequestIdDep,
    huntress: HuntressServiceDep,
    page: Annotated[int, Query(ge=1)] = 1,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> list[HuntressOrganization]:
    """List all organizations in the Huntress account."""
    from app.integrations.huntress.client import get_huntress_client

    client = get_huntress_client()
    return await client.list_organizations(page=page, limit=limit)
