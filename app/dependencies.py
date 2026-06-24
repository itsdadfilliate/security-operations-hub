"""
app/dependencies.py
====================
Shared FastAPI dependencies for common cross-cutting concerns.

These are imported by routers and endpoints to inject services,
extract request context, and enforce security policies.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends, Request

from app.services.audit_service import AuditService, get_audit_service
from app.services.auth_service import AuthService, get_auth_service
from app.services.webhook_service import WebhookService, get_webhook_service

# ---------------------------------------------------------------------------
# Service dependencies
# ---------------------------------------------------------------------------

AuditServiceDep = Annotated[AuditService, Depends(get_audit_service)]
AuthServiceDep = Annotated[AuthService, Depends(get_auth_service)]
WebhookServiceDep = Annotated[WebhookService, Depends(get_webhook_service)]


# ---------------------------------------------------------------------------
# Request context extraction
# ---------------------------------------------------------------------------


def get_request_id(request: Request) -> str:
    """Extract the request correlation ID injected by audit middleware."""
    return request.headers.get("X-Request-ID", "")


def get_client_ip(request: Request) -> str:
    """Extract the real client IP, respecting X-Forwarded-For."""
    forwarded_for = request.headers.get("X-Forwarded-For", "")
    if forwarded_for:
        return forwarded_for.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


RequestIdDep = Annotated[str, Depends(get_request_id)]
ClientIpDep = Annotated[str, Depends(get_client_ip)]
