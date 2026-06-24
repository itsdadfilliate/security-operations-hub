"""Health check endpoints.

Provides liveness (``/health``) and readiness (``/health/ready``) probes
suitable for use with Docker HEALTHCHECK, Kubernetes probes, and load-balancer
health checks. The readiness probe optionally validates downstream integration
connectivity when ``deep=true`` is supplied.
"""

from __future__ import annotations

import time
from typing import Annotated

from fastapi import APIRouter, Query
from fastapi.responses import JSONResponse

from app.config import get_settings
from app.core.logging import get_logger
from app.schemas.common import HealthResponse

logger = get_logger(__name__)
router = APIRouter()

# Module-level start time so uptime can be reported.
_start_time: float = time.monotonic()


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Liveness probe",
    description=(
        "Returns 200 OK when the application process is alive. "
        "Does not check downstream dependencies."
    ),
    tags=["Health"],
)
async def liveness() -> HealthResponse:
    """Liveness probe — always returns 200 while the process is running."""
    settings = get_settings()
    return HealthResponse(
        status="ok",
        version=settings.app.version,
        environment=settings.app.environment,
    )


@router.get(
    "/health/ready",
    summary="Readiness probe",
    description=(
        "Returns 200 when the application is ready to serve traffic. "
        "Pass ``deep=true`` to also check integration connectivity."
    ),
    tags=["Health"],
)
async def readiness(
    deep: Annotated[bool, Query(description="Perform deep connectivity checks")] = False,
) -> JSONResponse:
    """Readiness probe.

    Performs lightweight internal checks. With ``deep=true`` it also pings
    registered integration clients and reports each status individually.
    A single failed deep check causes the overall status to be ``degraded``
    but still returns HTTP 200 so the instance is not removed from rotation
    (the integration being down should not kill the pod).
    """
    settings = get_settings()
    uptime_seconds = round(time.monotonic() - _start_time, 1)

    payload: dict = {
        "status": "ok",
        "version": settings.app.version,
        "environment": settings.app.environment,
        "uptime_seconds": uptime_seconds,
    }

    if deep:
        checks: dict[str, dict] = {}
        overall_ok = True

        # Cloudflare
        try:
            from app.integrations.cloudflare.client import get_cloudflare_client

            cf_client = get_cloudflare_client()
            if cf_client is not None:
                ok = await cf_client.check_connectivity()
                checks["cloudflare"] = {"status": "ok" if ok else "error"}
                if not ok:
                    overall_ok = False
            else:
                checks["cloudflare"] = {"status": "not_configured"}
        except Exception as exc:  # noqa: BLE001
            checks["cloudflare"] = {"status": "error", "detail": str(exc)}
            overall_ok = False

        # Microsoft Graph
        try:
            from app.integrations.microsoft_graph.client import get_graph_client

            graph_client = get_graph_client()
            if graph_client is not None:
                ok = await graph_client.check_connectivity()
                checks["microsoft_graph"] = {"status": "ok" if ok else "error"}
                if not ok:
                    overall_ok = False
            else:
                checks["microsoft_graph"] = {"status": "not_configured"}
        except Exception as exc:  # noqa: BLE001
            checks["microsoft_graph"] = {"status": "error", "detail": str(exc)}
            overall_ok = False

        # Huntress
        try:
            from app.integrations.huntress.client import get_huntress_client

            huntress_client = get_huntress_client()
            if huntress_client is not None:
                ok = await huntress_client.check_connectivity()
                checks["huntress"] = {"status": "ok" if ok else "error"}
                if not ok:
                    overall_ok = False
            else:
                checks["huntress"] = {"status": "not_configured"}
        except Exception as exc:  # noqa: BLE001
            checks["huntress"] = {"status": "error", "detail": str(exc)}
            overall_ok = False

        # runZero
        try:
            from app.integrations.runzero.client import get_runzero_client

            rz_client = get_runzero_client()
            if rz_client is not None:
                ok = await rz_client.check_connectivity()
                checks["runzero"] = {"status": "ok" if ok else "error"}
                if not ok:
                    overall_ok = False
            else:
                checks["runzero"] = {"status": "not_configured"}
        except Exception as exc:  # noqa: BLE001
            checks["runzero"] = {"status": "error", "detail": str(exc)}
            overall_ok = False

        # Freshservice
        try:
            from app.integrations.freshservice.client import get_freshservice_client

            fs_client = get_freshservice_client()
            if fs_client is not None:
                ok = await fs_client.check_connectivity()
                checks["freshservice"] = {"status": "ok" if ok else "error"}
                if not ok:
                    overall_ok = False
            else:
                checks["freshservice"] = {"status": "not_configured"}
        except Exception as exc:  # noqa: BLE001
            checks["freshservice"] = {"status": "error", "detail": str(exc)}
            overall_ok = False

        payload["status"] = "ok" if overall_ok else "degraded"
        payload["checks"] = checks
        logger.info("health.readiness.deep", status=payload["status"], checks=checks)

    return JSONResponse(content=payload, status_code=200)
