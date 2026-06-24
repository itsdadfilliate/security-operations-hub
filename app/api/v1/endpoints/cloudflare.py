"""Cloudflare REST API endpoints.

Exposes Cloudflare zone, DNS, firewall, and Worker management operations
through the platform API. All endpoints require a valid API key and emit
structured audit events.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Path, Query, status

from app.core.exceptions import IntegrationNotConfiguredError
from app.core.logging import get_logger
from app.dependencies import AuditServiceDep, RequestIdDep
from app.integrations.cloudflare.service import CloudflareService, get_cloudflare_service
from app.middleware.auth import require_api_key
from app.schemas.cloudflare import (
    DNSRecordCreateRequest,
    DNSRecordResponse,
    FirewallRuleCreateRequest,
    FirewallRuleResponse,
    IPBlockRequest,
    WorkerDeployRequest,
    ZoneResponse,
)
from app.schemas.common import ErrorResponse, SuccessResponse

logger = get_logger(__name__)
router = APIRouter(dependencies=[Depends(require_api_key)])


def _get_cf_service() -> CloudflareService:
    try:
        return get_cloudflare_service()
    except IntegrationNotConfiguredError:
        from fastapi import HTTPException

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Cloudflare integration is not configured",
        )


CFServiceDep = Annotated[CloudflareService, Depends(_get_cf_service)]


# ---------------------------------------------------------------------------
# Zones
# ---------------------------------------------------------------------------


@router.get(
    "/cloudflare/zones",
    response_model=list[ZoneResponse],
    summary="List Cloudflare zones",
    tags=["Cloudflare"],
)
async def list_zones(
    request_id: RequestIdDep,
    cf: CFServiceDep,
) -> list[ZoneResponse]:
    """Return all Cloudflare zones accessible with the configured API token."""
    zones = await cf.list_zones(actor="api", request_id=request_id)
    return [ZoneResponse(**z.model_dump()) for z in zones]


# ---------------------------------------------------------------------------
# DNS Records
# ---------------------------------------------------------------------------


@router.get(
    "/cloudflare/zones/{zone_id}/dns",
    response_model=list[DNSRecordResponse],
    summary="List DNS records for a zone",
    tags=["Cloudflare"],
)
async def list_dns_records(
    zone_id: Annotated[str, Path(description="Cloudflare zone identifier")],
    request_id: RequestIdDep,
    cf: CFServiceDep,
    record_type: Annotated[str | None, Query(description="Filter by record type (A, CNAME…)")] = None,
) -> list[DNSRecordResponse]:
    """List DNS records for *zone_id*, optionally filtered by type."""
    from app.integrations.cloudflare.client import get_cloudflare_client

    client = get_cloudflare_client()
    params: dict = {}
    if record_type:
        params["type"] = record_type
    records = await client._get(f"/zones/{zone_id}/dns_records", params=params)
    return [DNSRecordResponse(**r) for r in records.get("result", [])]


@router.post(
    "/cloudflare/zones/{zone_id}/dns",
    response_model=DNSRecordResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a DNS record",
    tags=["Cloudflare"],
)
async def create_dns_record(
    zone_id: Annotated[str, Path(description="Cloudflare zone identifier")],
    body: DNSRecordCreateRequest,
    request_id: RequestIdDep,
    cf: CFServiceDep,
) -> DNSRecordResponse:
    """Create a new DNS record in the specified Cloudflare zone."""
    record = await cf.create_dns_record(
        zone_id=zone_id,
        record=body,
        actor="api",
        request_id=request_id,
    )
    return DNSRecordResponse(**record.model_dump())


@router.delete(
    "/cloudflare/zones/{zone_id}/dns/{record_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a DNS record",
    responses={404: {"model": ErrorResponse}},
    tags=["Cloudflare"],
)
async def delete_dns_record(
    zone_id: Annotated[str, Path(description="Cloudflare zone identifier")],
    record_id: Annotated[str, Path(description="DNS record identifier")],
    request_id: RequestIdDep,
    cf: CFServiceDep,
) -> None:
    """Delete a DNS record by ID."""
    await cf.delete_dns_record(
        zone_id=zone_id,
        record_id=record_id,
        actor="api",
        request_id=request_id,
    )


# ---------------------------------------------------------------------------
# Firewall / IP blocking
# ---------------------------------------------------------------------------


@router.post(
    "/cloudflare/zones/{zone_id}/firewall/rules",
    response_model=FirewallRuleResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a firewall rule",
    tags=["Cloudflare"],
)
async def create_firewall_rule(
    zone_id: Annotated[str, Path(description="Cloudflare zone identifier")],
    body: FirewallRuleCreateRequest,
    request_id: RequestIdDep,
    cf: CFServiceDep,
) -> FirewallRuleResponse:
    """Create a Cloudflare firewall rule on the specified zone."""
    from app.integrations.cloudflare.client import get_cloudflare_client

    client = get_cloudflare_client()
    result = await client.create_firewall_rule(zone_id, body)
    return FirewallRuleResponse(**result.model_dump())


@router.post(
    "/cloudflare/zones/{zone_id}/block-ip",
    response_model=SuccessResponse,
    summary="Block an IP address via Cloudflare firewall",
    description=(
        "Convenience endpoint that creates a Cloudflare firewall rule to block "
        "all traffic from the specified IP or CIDR. Suitable for rapid threat response."
    ),
    responses={503: {"model": ErrorResponse, "description": "Integration not configured"}},
    tags=["Cloudflare"],
)
async def block_ip(
    zone_id: Annotated[str, Path(description="Cloudflare zone identifier")],
    body: IPBlockRequest,
    request_id: RequestIdDep,
    cf: CFServiceDep,
) -> SuccessResponse:
    """Block an IP or CIDR range on a Cloudflare zone immediately."""
    rule = await cf.block_ip(
        zone_id=zone_id,
        ip_or_cidr=body.ip_or_cidr,
        notes=body.notes,
        actor="api",
        request_id=request_id,
    )
    return SuccessResponse(
        message=f"IP {body.ip_or_cidr} blocked",
        data={"rule_id": rule.id if rule else None},
    )


# ---------------------------------------------------------------------------
# Workers
# ---------------------------------------------------------------------------


@router.post(
    "/cloudflare/workers/{script_name}",
    response_model=SuccessResponse,
    summary="Deploy a Cloudflare Worker script",
    description=(
        "Uploads or updates a Cloudflare Worker script by name. "
        "The ``script`` field should contain the full JS/WASM bundle."
    ),
    tags=["Cloudflare"],
)
async def deploy_worker(
    script_name: Annotated[str, Path(description="Worker script name (slug)")],
    body: WorkerDeployRequest,
    request_id: RequestIdDep,
    cf: CFServiceDep,
) -> SuccessResponse:
    """Deploy or update a Cloudflare Worker script."""
    await cf.deploy_worker(
        account_id=body.account_id,
        script_name=script_name,
        script_content=body.script,
        actor="api",
        request_id=request_id,
    )
    return SuccessResponse(message=f"Worker '{script_name}' deployed successfully")
