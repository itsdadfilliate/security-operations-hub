"""runZero asset discovery REST API endpoints.

Provides read access to runZero network asset inventory and the ability
to trigger new scans programmatically.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Path, Query, status

from app.core.exceptions import IntegrationNotConfiguredError
from app.core.logging import get_logger
from app.dependencies import RequestIdDep
from app.integrations.runzero.models import RunZeroAsset, RunZeroScan, RunZeroSite
from app.integrations.runzero.service import RunZeroService, get_runzero_service
from app.middleware.auth import require_api_key
from app.schemas.common import ErrorResponse, SuccessResponse

logger = get_logger(__name__)
router = APIRouter(dependencies=[Depends(require_api_key)])


def _get_runzero_svc() -> RunZeroService:
    try:
        return get_runzero_service()
    except IntegrationNotConfiguredError:
        from fastapi import HTTPException

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="runZero integration is not configured",
        )


RunZeroServiceDep = Annotated[RunZeroService, Depends(_get_runzero_svc)]


# ---------------------------------------------------------------------------
# Assets
# ---------------------------------------------------------------------------


@router.get(
    "/runzero/assets",
    response_model=list[RunZeroAsset],
    summary="List runZero discovered assets",
    description=(
        "Returns network assets discovered by runZero. "
        "Supports runZero query syntax via the ``search`` parameter."
    ),
    tags=["runZero"],
)
async def list_assets(
    request_id: RequestIdDep,
    rz: RunZeroServiceDep,
    search: Annotated[
        str | None,
        Query(description="runZero search query (e.g. 'os:windows alive:t')"),
    ] = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
) -> list[RunZeroAsset]:
    """Return network assets matching the optional search query."""
    return await rz.list_assets(
        search_query=search,
        limit=limit,
        actor="api",
        request_id=request_id,
    )


@router.get(
    "/runzero/assets/{asset_id}",
    response_model=RunZeroAsset,
    summary="Get a single runZero asset",
    responses={404: {"model": ErrorResponse}},
    tags=["runZero"],
)
async def get_asset(
    asset_id: Annotated[str, Path(description="runZero asset UUID")],
    request_id: RequestIdDep,
    rz: RunZeroServiceDep,
) -> RunZeroAsset:
    """Retrieve full asset details by runZero asset UUID."""
    from app.integrations.runzero.client import get_runzero_client

    client = get_runzero_client()
    return await client.get_asset(asset_id)


# ---------------------------------------------------------------------------
# Sites
# ---------------------------------------------------------------------------


@router.get(
    "/runzero/sites",
    response_model=list[RunZeroSite],
    summary="List runZero sites",
    description="Returns all configured runZero sites (network segments).",
    tags=["runZero"],
)
async def list_sites(
    request_id: RequestIdDep,
    rz: RunZeroServiceDep,
) -> list[RunZeroSite]:
    """List all runZero site definitions."""
    from app.integrations.runzero.client import get_runzero_client

    client = get_runzero_client()
    return await client.list_sites()


# ---------------------------------------------------------------------------
# Scans
# ---------------------------------------------------------------------------


@router.get(
    "/runzero/scans",
    response_model=list[RunZeroScan],
    summary="List runZero scans",
    tags=["runZero"],
)
async def list_scans(
    request_id: RequestIdDep,
    rz: RunZeroServiceDep,
) -> list[RunZeroScan]:
    """List all runZero scan tasks."""
    from app.integrations.runzero.client import get_runzero_client

    client = get_runzero_client()
    return await client.list_scans()


@router.post(
    "/runzero/scans",
    response_model=SuccessResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Trigger a runZero scan",
    description=(
        "Initiates a new runZero network scan on the specified site. "
        "Returns 202 Accepted — poll ``/runzero/scans`` to track progress."
    ),
    tags=["runZero"],
)
async def start_scan(
    request_id: RequestIdDep,
    rz: RunZeroServiceDep,
    site_id: Annotated[str, Query(description="runZero site UUID to scan")],
    scan_name: Annotated[str | None, Query(description="Optional human-readable scan name")] = None,
) -> SuccessResponse:
    """Trigger a new runZero network discovery scan."""
    scan = await rz.start_scan(
        site_id=site_id,
        scan_name=scan_name or f"api-triggered-{request_id}",
        actor="api",
        request_id=request_id,
    )
    return SuccessResponse(
        message="Scan initiated",
        data={"scan_id": str(scan.id) if scan else None, "site_id": site_id},
    )
