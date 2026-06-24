"""Inbound webhook ingestion endpoints.

This module is the single entry-point for all inbound webhooks from external
platforms (Cloudflare, Huntress, runZero, Freshservice, etc.).

Architecture notes
------------------
* Every vendor posts to its own path so that per-vendor signature verification
  can be applied correctly by :class:`~app.services.webhook_service.WebhookService`.
* The handler functions are intentionally thin — they delegate all verification,
  idempotency, and dispatch logic to the service layer.
* HTTP 202 Accepted is returned immediately after enqueuing; actual processing
  happens synchronously within the request (async). For high-throughput
  deployments this can be swapped for a background task or message queue.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, Request, status
from fastapi.responses import JSONResponse

from app.core.exceptions import (
    WebhookReplayError,
    WebhookSignatureError,
)
from app.core.logging import get_logger
from app.dependencies import AuditServiceDep, RequestIdDep
from app.middleware.auth import require_api_key
from app.models.webhook import WebhookSource
from app.schemas.common import ErrorResponse
from app.schemas.webhook import WebhookEventResponse
from app.services.webhook_service import WebhookService, get_webhook_service

logger = get_logger(__name__)
router = APIRouter()


def _get_webhook_service() -> WebhookService:
    return get_webhook_service()


WebhookServiceDep = Annotated[WebhookService, Depends(_get_webhook_service)]


# ---------------------------------------------------------------------------
# Cloudflare webhooks
# ---------------------------------------------------------------------------


@router.post(
    "/webhooks/cloudflare",
    status_code=status.HTTP_202_ACCEPTED,
    summary="Receive Cloudflare webhook",
    description=(
        "Accepts inbound event notifications from Cloudflare (WAF, DDoS, DNS, etc.). "
        "The ``CF-Webhook-Auth`` header is validated against the configured secret."
    ),
    response_model=WebhookEventResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Signature invalid or replay detected"},
        500: {"model": ErrorResponse, "description": "Internal processing error"},
    },
    tags=["Webhooks"],
)
async def cloudflare_webhook(
    request: Request,
    request_id: RequestIdDep,
    webhook_svc: WebhookServiceDep,
    audit: AuditServiceDep,
    cf_webhook_auth: Annotated[str | None, Header(alias="CF-Webhook-Auth")] = None,
    x_cf_event_id: Annotated[str | None, Header(alias="X-CF-Event-ID")] = None,
) -> WebhookEventResponse:
    """Handle a Cloudflare webhook delivery.

    Cloudflare signs webhook requests using a bearer token sent in the
    ``CF-Webhook-Auth`` header. The payload is raw JSON.
    """
    raw_body: bytes = await request.body()
    payload: dict[str, Any] = await request.json()

    logger.info(
        "webhook.cloudflare.received",
        request_id=request_id,
        event_id=x_cf_event_id,
        content_length=len(raw_body),
    )

    try:
        event = await webhook_svc.process(
            source=WebhookSource.CLOUDFLARE,
            payload=payload,
            raw_body=raw_body,
            signature_header=cf_webhook_auth,
            event_id=x_cf_event_id,
            request_id=request_id,
        )
    except WebhookSignatureError as exc:
        logger.warning("webhook.cloudflare.signature_invalid", request_id=request_id, error=str(exc))
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"detail": "Invalid webhook signature"},
        )
    except WebhookReplayError as exc:
        logger.warning("webhook.cloudflare.replay", request_id=request_id, error=str(exc))
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"detail": "Duplicate event rejected"},
        )

    return WebhookEventResponse(
        event_id=str(event.id),
        source=event.source,
        status=event.status,
        received_at=event.received_at,
    )


# ---------------------------------------------------------------------------
# Huntress webhooks
# ---------------------------------------------------------------------------


@router.post(
    "/webhooks/huntress",
    status_code=status.HTTP_202_ACCEPTED,
    summary="Receive Huntress webhook",
    description=(
        "Accepts inbound event notifications from Huntress EDR "
        "(incident reports, agent status changes, etc.). "
        "HMAC-SHA256 signature is verified against ``X-Huntress-Signature``."
    ),
    response_model=WebhookEventResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Signature invalid or replay detected"},
    },
    tags=["Webhooks"],
)
async def huntress_webhook(
    request: Request,
    request_id: RequestIdDep,
    webhook_svc: WebhookServiceDep,
    x_huntress_signature: Annotated[str | None, Header(alias="X-Huntress-Signature")] = None,
    x_huntress_event_id: Annotated[str | None, Header(alias="X-Huntress-Event-ID")] = None,
) -> WebhookEventResponse:
    """Handle a Huntress webhook delivery."""
    raw_body: bytes = await request.body()
    payload: dict[str, Any] = await request.json()

    logger.info(
        "webhook.huntress.received",
        request_id=request_id,
        event_id=x_huntress_event_id,
        content_length=len(raw_body),
    )

    try:
        event = await webhook_svc.process(
            source=WebhookSource.HUNTRESS,
            payload=payload,
            raw_body=raw_body,
            signature_header=x_huntress_signature,
            event_id=x_huntress_event_id,
            request_id=request_id,
        )
    except WebhookSignatureError as exc:
        logger.warning("webhook.huntress.signature_invalid", request_id=request_id, error=str(exc))
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"detail": "Invalid webhook signature"},
        )
    except WebhookReplayError as exc:
        logger.warning("webhook.huntress.replay", request_id=request_id, error=str(exc))
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"detail": "Duplicate event rejected"},
        )

    return WebhookEventResponse(
        event_id=str(event.id),
        source=event.source,
        status=event.status,
        received_at=event.received_at,
    )


# ---------------------------------------------------------------------------
# runZero webhooks
# ---------------------------------------------------------------------------


@router.post(
    "/webhooks/runzero",
    status_code=status.HTTP_202_ACCEPTED,
    summary="Receive runZero webhook",
    description=(
        "Accepts asset discovery and scan-completion notifications from runZero. "
        "Signature verified via ``X-RunZero-Signature``."
    ),
    response_model=WebhookEventResponse,
    tags=["Webhooks"],
)
async def runzero_webhook(
    request: Request,
    request_id: RequestIdDep,
    webhook_svc: WebhookServiceDep,
    x_runzero_signature: Annotated[str | None, Header(alias="X-RunZero-Signature")] = None,
    x_runzero_event_id: Annotated[str | None, Header(alias="X-RunZero-Event-ID")] = None,
) -> WebhookEventResponse:
    """Handle a runZero webhook delivery."""
    raw_body: bytes = await request.body()
    payload: dict[str, Any] = await request.json()

    logger.info(
        "webhook.runzero.received",
        request_id=request_id,
        content_length=len(raw_body),
    )

    try:
        event = await webhook_svc.process(
            source=WebhookSource.RUNZERO,
            payload=payload,
            raw_body=raw_body,
            signature_header=x_runzero_signature,
            event_id=x_runzero_event_id,
            request_id=request_id,
        )
    except WebhookSignatureError as exc:
        logger.warning("webhook.runzero.signature_invalid", request_id=request_id, error=str(exc))
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"detail": "Invalid webhook signature"},
        )
    except WebhookReplayError as exc:
        logger.warning("webhook.runzero.replay", request_id=request_id, error=str(exc))
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"detail": "Duplicate event rejected"},
        )

    return WebhookEventResponse(
        event_id=str(event.id),
        source=event.source,
        status=event.status,
        received_at=event.received_at,
    )


# ---------------------------------------------------------------------------
# Freshservice webhooks
# ---------------------------------------------------------------------------


@router.post(
    "/webhooks/freshservice",
    status_code=status.HTTP_202_ACCEPTED,
    summary="Receive Freshservice webhook",
    description=(
        "Accepts ticket lifecycle notifications from Freshservice. "
        "Signature verified via ``X-Freshservice-Signature``."
    ),
    response_model=WebhookEventResponse,
    tags=["Webhooks"],
)
async def freshservice_webhook(
    request: Request,
    request_id: RequestIdDep,
    webhook_svc: WebhookServiceDep,
    x_freshservice_signature: Annotated[
        str | None, Header(alias="X-Freshservice-Signature")
    ] = None,
    x_freshservice_event_id: Annotated[
        str | None, Header(alias="X-Freshservice-Event-ID")
    ] = None,
) -> WebhookEventResponse:
    """Handle a Freshservice webhook delivery."""
    raw_body: bytes = await request.body()
    payload: dict[str, Any] = await request.json()

    logger.info(
        "webhook.freshservice.received",
        request_id=request_id,
        content_length=len(raw_body),
    )

    try:
        event = await webhook_svc.process(
            source=WebhookSource.FRESHSERVICE,
            payload=payload,
            raw_body=raw_body,
            signature_header=x_freshservice_signature,
            event_id=x_freshservice_event_id,
            request_id=request_id,
        )
    except WebhookSignatureError as exc:
        logger.warning(
            "webhook.freshservice.signature_invalid", request_id=request_id, error=str(exc)
        )
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"detail": "Invalid webhook signature"},
        )
    except WebhookReplayError as exc:
        logger.warning("webhook.freshservice.replay", request_id=request_id, error=str(exc))
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"detail": "Duplicate event rejected"},
        )

    return WebhookEventResponse(
        event_id=str(event.id),
        source=event.source,
        status=event.status,
        received_at=event.received_at,
    )


# ---------------------------------------------------------------------------
# Generic / internal webhooks (authenticated with platform API key)
# ---------------------------------------------------------------------------


@router.post(
    "/webhooks/internal",
    status_code=status.HTTP_202_ACCEPTED,
    summary="Internal authenticated webhook",
    description=(
        "Accepts events from internal automation or custom scripts. "
        "Requires a valid platform API key in the ``X-API-Key`` header."
    ),
    dependencies=[Depends(require_api_key)],
    tags=["Webhooks"],
)
async def internal_webhook(
    request: Request,
    request_id: RequestIdDep,
    audit: AuditServiceDep,
) -> JSONResponse:
    """Authenticated internal event submission endpoint.

    This endpoint is intended for internal tooling, scripts, and CI/CD
    pipelines that need to push events into the platform without going
    through a vendor-specific signing scheme.
    """
    payload: dict[str, Any] = await request.json()
    event_type: str = payload.get("event_type", "unknown")

    logger.info(
        "webhook.internal.received",
        request_id=request_id,
        event_type=event_type,
    )

    # Add downstream routing logic here as needed.
    return JSONResponse(
        status_code=status.HTTP_202_ACCEPTED,
        content={"status": "accepted", "event_type": event_type, "request_id": request_id},
    )
