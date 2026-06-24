"""
app/middleware/auth.py
======================
Authentication helpers used as FastAPI dependencies (not global middleware).

Using dependencies rather than global middleware allows:
- Public endpoints (health, docs) to remain unauthenticated.
- Different auth schemes to be composed per-router.
- Easy testing via dependency overrides.

Provided dependencies:
- ``require_api_key`` — validates the X-API-Key header.
- ``require_jwt`` — validates a Bearer JWT token.
- ``require_any_auth`` — accepts either API key or JWT.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends, Header, HTTPException, Security, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer

from app.config import settings
from app.core.exceptions import AuthenticationError, InvalidAPIKeyError
from app.core.logging import get_logger
from app.services.auth_service import AuthService, TokenPayload, get_auth_service

logger = get_logger(__name__)

# ---------------------------------------------------------------------------
# Scheme definitions (used by FastAPI to populate OpenAPI securitySchemes)
# ---------------------------------------------------------------------------

_api_key_scheme = APIKeyHeader(
    name=settings.api_key_header,
    auto_error=False,
    description="API key — include in the X-API-Key request header.",
)

_bearer_scheme = HTTPBearer(
    auto_error=False,
    description="JWT Bearer token — include as 'Authorization: Bearer <token>'.",
)


# ---------------------------------------------------------------------------
# API Key dependency
# ---------------------------------------------------------------------------


async def require_api_key(
    api_key: Annotated[str | None, Security(_api_key_scheme)] = None,
    auth_service: AuthService = Depends(get_auth_service),
) -> str:
    """
    FastAPI dependency that enforces API key authentication.

    Returns:
        The validated API key string (for use in audit logging).

    Raises:
        HTTPException(401): If the API key is absent or invalid.
    """
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="API key required.",
            headers={"WWW-Authenticate": f'APIKey realm="{settings.api_key_header}"'},
        )

    try:
        await auth_service.authenticate_api_key(api_key)
    except InvalidAPIKeyError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired API key.",
            headers={"WWW-Authenticate": f'APIKey realm="{settings.api_key_header}"'},
        )

    # Return the key prefix only (for safe audit logging — never log full key)
    return f"apikey:{api_key[:12]}..."


# ---------------------------------------------------------------------------
# JWT Bearer dependency
# ---------------------------------------------------------------------------


async def require_jwt(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Security(_bearer_scheme)] = None,
    auth_service: AuthService = Depends(get_auth_service),
) -> TokenPayload:
    """
    FastAPI dependency that enforces JWT Bearer authentication.

    Returns:
        The parsed ``TokenPayload`` from the verified JWT.

    Raises:
        HTTPException(401): If the token is absent, expired, or invalid.
    """
    if not credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer token required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        payload = auth_service.verify_access_token(credentials.credentials)
    except AuthenticationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        )

    return payload


# ---------------------------------------------------------------------------
# Combined dependency — accepts either auth scheme
# ---------------------------------------------------------------------------


async def require_any_auth(
    api_key: Annotated[str | None, Security(_api_key_scheme)] = None,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Security(_bearer_scheme)] = None,
    auth_service: AuthService = Depends(get_auth_service),
) -> str:
    """
    FastAPI dependency that accepts an API key OR a JWT Bearer token.

    Returns:
        A string actor identifier for audit logging.

    Raises:
        HTTPException(401): If neither credential is present or valid.
    """
    if api_key:
        return await require_api_key(api_key, auth_service)

    if credentials:
        payload = await require_jwt(credentials, auth_service)
        return f"jwt:{payload.sub}"

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required (API key or Bearer token).",
        headers={"WWW-Authenticate": 'Bearer, APIKey realm="X-API-Key"'},
    )
