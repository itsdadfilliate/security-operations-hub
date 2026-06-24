"""FastAPI application factory.

This module defines :func:`create_app` which builds the fully configured
:class:`~fastapi.FastAPI` instance. The module-level ``app`` object is the
ASGI entry-point consumed by Gunicorn/Uvicorn.

Startup / shutdown lifecycle
-----------------------------
The ``lifespan`` async context manager handles:

1. Logging initialisation.
2. HTTP client pool creation for integration clients.
3. Integration client ``initialize()`` calls (token pre-fetch, connectivity
   validation etc.).
4. Graceful cleanup of HTTP client pools on shutdown.

Middleware stack (applied in declaration order, executed in reverse)
--------------------------------------------------------------------
1. :class:`~app.middleware.security_headers.SecurityHeadersMiddleware`
   — adds hardened HTTP response headers.
2. ``SlowAPI`` rate limiting via ``RateLimitMiddleware``.
3. :class:`~app.middleware.audit.RequestAuditMiddleware`
   — attaches ``X-Request-ID``, binds structlog context.
"""

from __future__ import annotations

import contextlib
from collections.abc import AsyncGenerator

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware

from app.api.v1.router import api_v1_router
from app.config import get_settings
from app.core.exceptions import (
    AuthenticationError,
    AuthorizationError,
    CyberPlatformError,
    IntegrationError,
    NotFoundError,
    RateLimitError,
    ValidationError,
    WebhookSignatureError,
)
from app.core.logging import configure_logging, get_logger
from app.core.rate_limiter import limiter
from app.middleware.audit import RequestAuditMiddleware
from app.middleware.security_headers import SecurityHeadersMiddleware

logger = get_logger(__name__)


# ---------------------------------------------------------------------------
# Lifespan
# ---------------------------------------------------------------------------


@contextlib.asynccontextmanager
async def lifespan(application: FastAPI) -> AsyncGenerator[None, None]:
    """Manage application startup and shutdown lifecycle."""
    settings = get_settings()
    configure_logging(level=settings.app.log_level, json_logs=settings.app.json_logs)
    logger.info(
        "cyberplatform.startup",
        version=settings.app.version,
        environment=settings.app.environment,
    )

    # Initialise integration clients that are configured.
    # Clients whose credentials are absent simply skip gracefully.
    _integration_clients = []

    with contextlib.suppress(Exception):
        from app.integrations.cloudflare.client import get_cloudflare_client

        cf = get_cloudflare_client()
        if cf:
            await cf.initialize()
            _integration_clients.append(cf)

    with contextlib.suppress(Exception):
        from app.integrations.microsoft_graph.client import get_graph_client

        graph = get_graph_client()
        if graph:
            await graph.initialize()
            _integration_clients.append(graph)

    with contextlib.suppress(Exception):
        from app.integrations.huntress.client import get_huntress_client

        huntress = get_huntress_client()
        if huntress:
            await huntress.initialize()
            _integration_clients.append(huntress)

    with contextlib.suppress(Exception):
        from app.integrations.runzero.client import get_runzero_client

        runzero = get_runzero_client()
        if runzero:
            await runzero.initialize()
            _integration_clients.append(runzero)

    with contextlib.suppress(Exception):
        from app.integrations.freshservice.client import get_freshservice_client

        fs = get_freshservice_client()
        if fs:
            await fs.initialize()
            _integration_clients.append(fs)

    logger.info("cyberplatform.ready", integrations_loaded=len(_integration_clients))

    yield  # ── application is running ──────────────────────────────────────

    logger.info("cyberplatform.shutdown")
    for client in _integration_clients:
        with contextlib.suppress(Exception):
            await client.close()


# ---------------------------------------------------------------------------
# Exception handlers
# ---------------------------------------------------------------------------


async def _platform_exception_handler(request: Request, exc: CyberPlatformError) -> JSONResponse:
    """Translate platform domain exceptions into RFC 7807-style JSON responses."""
    status_map: dict[type[CyberPlatformError], int] = {
        AuthenticationError: status.HTTP_401_UNAUTHORIZED,
        AuthorizationError: status.HTTP_403_FORBIDDEN,
        ValidationError: status.HTTP_422_UNPROCESSABLE_ENTITY,
        NotFoundError: status.HTTP_404_NOT_FOUND,
        RateLimitError: status.HTTP_429_TOO_MANY_REQUESTS,
        WebhookSignatureError: status.HTTP_400_BAD_REQUEST,
        IntegrationError: status.HTTP_502_BAD_GATEWAY,
    }
    http_status = status.HTTP_500_INTERNAL_SERVER_ERROR
    for exc_type, code in status_map.items():
        if isinstance(exc, exc_type):
            http_status = code
            break

    logger.warning(
        "exception.platform",
        exc_type=type(exc).__name__,
        message=exc.message,
        status=http_status,
    )

    return JSONResponse(
        status_code=http_status,
        content={
            "error": type(exc).__name__,
            "message": exc.message,
            "details": exc.details,
        },
    )


async def _validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    """Return a clean 422 body for Pydantic / FastAPI validation failures."""
    logger.debug("exception.validation", errors=exc.errors())
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={
            "error": "ValidationError",
            "message": "Request validation failed",
            "details": exc.errors(),
        },
    )


async def _unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Catch-all handler — prevents stack traces leaking to clients."""
    logger.exception("exception.unhandled", exc_info=exc)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "error": "InternalServerError",
            "message": "An unexpected error occurred",
            "details": {},
        },
    )


# ---------------------------------------------------------------------------
# Application factory
# ---------------------------------------------------------------------------


def create_app() -> FastAPI:
    """Construct and return the configured FastAPI application.

    This factory pattern keeps configuration, middleware registration, and
    exception handler wiring separate from the module-level ``app`` object,
    which makes testing straightforward — just call ``create_app()`` with
    overridden settings.
    """
    settings = get_settings()

    application = FastAPI(
        title=settings.app.name,
        description=(
            "Cybersecurity automation and integration platform. "
            "Centralises Cloudflare, Microsoft Graph, Huntress, runZero, "
            "and Freshservice operations with a unified audit trail."
        ),
        version=settings.app.version,
        docs_url="/docs" if settings.app.environment != "production" else None,
        redoc_url="/redoc" if settings.app.environment != "production" else None,
        openapi_url="/openapi.json" if settings.app.environment != "production" else None,
        lifespan=lifespan,
    )

    # ── Rate limiter state ────────────────────────────────────────────────
    application.state.limiter = limiter

    # ── Middleware (registered in reverse execution order) ────────────────
    # CORS — configure allowed_origins via APP_CORS_ORIGINS env var
    cors_origins = getattr(settings.app, "cors_origins", ["*"])
    application.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )

    # SlowAPI rate limiting
    application.add_middleware(SlowAPIMiddleware)

    # Audit / correlation ID middleware
    application.add_middleware(RequestAuditMiddleware)

    # Security response headers
    application.add_middleware(SecurityHeadersMiddleware)

    # ── Exception handlers ────────────────────────────────────────────────
    application.add_exception_handler(CyberPlatformError, _platform_exception_handler)  # type: ignore[arg-type]
    application.add_exception_handler(RequestValidationError, _validation_exception_handler)  # type: ignore[arg-type]
    application.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)  # type: ignore[arg-type]
    application.add_exception_handler(Exception, _unhandled_exception_handler)

    # ── Routers ───────────────────────────────────────────────────────────
    application.include_router(api_v1_router, prefix="/api/v1")

    return application


# Module-level ASGI app consumed by Gunicorn / Uvicorn.
app: FastAPI = create_app()
