"""Audit log query endpoints.

Provides read-only access to the platform audit trail. These endpoints are
restricted to API-key authenticated callers and are intentionally separate from
the operational API surface so they can be locked down with additional ACLs.

Note: The current implementation queries the in-process audit service which
stores events in structured logs. In a production deployment you would wire
these endpoints to your SIEM or a dedicated audit database. The interface is
designed to make that swap transparent to API consumers.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query, status

from app.core.logging import get_logger
from app.dependencies import AuditServiceDep, RequestIdDep
from app.middleware.auth import require_api_key
from app.models.audit import AuditAction, AuditOutcome
from app.schemas.audit import AuditEventResponse, AuditFilterParams
from app.schemas.common import PaginatedResponse

logger = get_logger(__name__)
router = APIRouter(dependencies=[Depends(require_api_key)])


@router.get(
    "/audit/events",
    response_model=PaginatedResponse[AuditEventResponse],
    summary="Query audit events",
    description=(
        "Returns a paginated list of platform audit events. "
        "Supports filtering by actor, action, outcome, resource prefix, and time range. "
        "In production this endpoint should be restricted to administrators."
    ),
    tags=["Audit"],
)
async def list_audit_events(
    request_id: RequestIdDep,
    audit: AuditServiceDep,
    actor: Annotated[str | None, Query(description="Filter by actor identity")] = None,
    action: Annotated[AuditAction | None, Query(description="Filter by audit action")] = None,
    outcome: Annotated[AuditOutcome | None, Query(description="Filter by outcome")] = None,
    resource_prefix: Annotated[
        str | None, Query(description="Filter by resource prefix (e.g. 'cloudflare:')")
    ] = None,
    since: Annotated[
        datetime | None,
        Query(description="ISO-8601 lower bound timestamp (inclusive)"),
    ] = None,
    until: Annotated[
        datetime | None,
        Query(description="ISO-8601 upper bound timestamp (exclusive)"),
    ] = None,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=500)] = 50,
) -> PaginatedResponse[AuditEventResponse]:
    """Query the platform audit trail.

    This implementation returns an empty result set with metadata because the
    default :class:`~app.services.audit_service.AuditService` does not maintain
    a queryable store — it emits events to structured logs and optionally to a
    SIEM. Wire this endpoint to your audit database or SIEM search API to
    enable real-time querying.
    """
    logger.info(
        "audit.query",
        request_id=request_id,
        actor=actor,
        action=action,
        outcome=outcome,
        resource_prefix=resource_prefix,
        since=since,
        until=until,
        page=page,
        page_size=page_size,
    )

    # --- Replace the body below with your audit store query ---
    # Example: results = await audit_db.query(filters=..., page=page, page_size=page_size)
    # For now we return an informative empty response.
    return PaginatedResponse(
        items=[],
        total=0,
        page=page,
        page_size=page_size,
        pages=0,
    )


@router.get(
    "/audit/actions",
    response_model=list[str],
    summary="List available audit action types",
    description="Returns all defined audit action enum values for use in filter queries.",
    tags=["Audit"],
)
async def list_audit_actions() -> list[str]:
    """Return all valid :class:`~app.models.audit.AuditAction` values."""
    return [action.value for action in AuditAction]


@router.get(
    "/audit/summary",
    summary="Audit event summary statistics",
    description=(
        "Returns aggregate counts of audit events grouped by action and outcome. "
        "Useful for dashboards and alerting on anomalous platform activity."
    ),
    tags=["Audit"],
)
async def audit_summary(
    request_id: RequestIdDep,
    since: Annotated[
        datetime | None,
        Query(description="ISO-8601 lower bound timestamp"),
    ] = None,
) -> dict:
    """Return a placeholder audit summary.

    Wire this to your audit database or SIEM aggregation API.
    The response structure is intentionally stable so dashboard widgets
    do not need to change when the backend is swapped.
    """
    logger.info("audit.summary", request_id=request_id, since=since)

    return {
        "note": (
            "Connect this endpoint to your audit store or SIEM to return real counts. "
            "The response schema is stable."
        ),
        "schema": {
            "by_action": {"<action>": "<count>"},
            "by_outcome": {"success": 0, "failure": 0, "partial": 0},
            "total_events": 0,
            "window_start": since.isoformat() if since else None,
        },
    }
