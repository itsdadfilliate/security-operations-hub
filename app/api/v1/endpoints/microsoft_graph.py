"""Microsoft Graph API endpoints.

Exposes user, device, and security alert data from Microsoft Graph through the
platform API. All endpoints require a valid API key.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Path, Query, status

from app.core.exceptions import IntegrationNotConfiguredError
from app.core.logging import get_logger
from app.dependencies import RequestIdDep
from app.integrations.microsoft_graph.models import GraphDevice, GraphSecurityAlert, GraphUser
from app.integrations.microsoft_graph.service import MicrosoftGraphService, get_graph_service
from app.middleware.auth import require_api_key
from app.schemas.common import ErrorResponse

logger = get_logger(__name__)
router = APIRouter(dependencies=[Depends(require_api_key)])


def _get_graph_svc() -> MicrosoftGraphService:
    try:
        return get_graph_service()
    except IntegrationNotConfiguredError:
        from fastapi import HTTPException

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Microsoft Graph integration is not configured",
        )


GraphServiceDep = Annotated[MicrosoftGraphService, Depends(_get_graph_svc)]


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------


@router.get(
    "/graph/users",
    response_model=list[GraphUser],
    summary="List Azure AD / Entra ID users",
    description="Returns users from Microsoft Graph with optional OData filter support.",
    tags=["Microsoft Graph"],
)
async def list_users(
    request_id: RequestIdDep,
    graph: GraphServiceDep,
    filter_query: Annotated[
        str | None, Query(alias="$filter", description="OData filter expression")
    ] = None,
    select: Annotated[
        str | None, Query(alias="$select", description="Comma-separated property list")
    ] = None,
) -> list[GraphUser]:
    """List users from Entra ID (Azure AD)."""
    return await graph.list_users(
        filter_query=filter_query,
        select=select,
        actor="api",
        request_id=request_id,
    )


@router.get(
    "/graph/users/{user_id}",
    response_model=GraphUser,
    summary="Get a single Entra ID user",
    responses={404: {"model": ErrorResponse}},
    tags=["Microsoft Graph"],
)
async def get_user(
    user_id: Annotated[str, Path(description="User object ID or UPN")],
    request_id: RequestIdDep,
    graph: GraphServiceDep,
) -> GraphUser:
    """Retrieve a single user by object ID or User Principal Name."""
    return await graph.get_user(user_id=user_id, actor="api", request_id=request_id)


# ---------------------------------------------------------------------------
# Devices
# ---------------------------------------------------------------------------


@router.get(
    "/graph/devices",
    response_model=list[GraphDevice],
    summary="List Entra ID registered devices",
    tags=["Microsoft Graph"],
)
async def list_devices(
    request_id: RequestIdDep,
    graph: GraphServiceDep,
    filter_query: Annotated[
        str | None, Query(alias="$filter", description="OData filter expression")
    ] = None,
) -> list[GraphDevice]:
    """List devices registered in Microsoft Entra ID."""
    return await graph.list_devices(
        filter_query=filter_query,
        actor="api",
        request_id=request_id,
    )


# ---------------------------------------------------------------------------
# Security Alerts
# ---------------------------------------------------------------------------


@router.get(
    "/graph/security/alerts",
    response_model=list[GraphSecurityAlert],
    summary="List Microsoft Defender / Sentinel security alerts",
    description=(
        "Returns security alerts from Microsoft Graph Security API. "
        "Includes alerts from Defender for Endpoint, Identity, and Cloud Apps."
    ),
    tags=["Microsoft Graph"],
)
async def list_security_alerts(
    request_id: RequestIdDep,
    graph: GraphServiceDep,
    severity: Annotated[
        str | None,
        Query(description="Filter by severity: low | medium | high | informational"),
    ] = None,
    status_filter: Annotated[
        str | None,
        Query(alias="status", description="Filter by status: newAlert | inProgress | resolved"),
    ] = None,
    top: Annotated[int, Query(description="Maximum number of results (1-1000)", ge=1, le=1000)] = 100,
) -> list[GraphSecurityAlert]:
    """List security alerts from the Microsoft Graph Security API."""
    filter_parts: list[str] = []
    if severity:
        filter_parts.append(f"severity eq '{severity}'")
    if status_filter:
        filter_parts.append(f"status eq '{status_filter}'")

    filter_query = " and ".join(filter_parts) if filter_parts else None

    return await graph.list_security_alerts(
        filter_query=filter_query,
        top=top,
        actor="api",
        request_id=request_id,
    )
