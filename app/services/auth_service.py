"""
app/services/auth_service.py
=============================
Authentication service — validates credentials and issues/verifies tokens.

Separating auth logic from HTTP concerns (middleware/dependencies) means:
- Auth rules can be tested without spinning up FastAPI.
- OAuth flows can be added without touching route handlers.
- The audit service is always called from one place.

OAuth-ready: The ``OAuthTokenResponse`` schema and the ``exchange_oauth_code``
stub are placeholders for adding OAuth 2.0 Authorization Code or Client
Credentials flows. Fill in with your IdP's SDK (MSAL, Google Auth, etc.).
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from pydantic import BaseModel

from app.core.exceptions import AuthenticationError, InvalidAPIKeyError
from app.core.logging import get_logger
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    validate_api_key,
)
from app.models.audit import AuditAction, AuditOutcome

logger = get_logger(__name__)


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------


class OAuthTokenResponse(BaseModel):
    """Response body for token endpoints."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int
    refresh_token: str | None = None
    scope: str = ""


class TokenPayload(BaseModel):
    """Parsed JWT payload for downstream use."""

    sub: str
    type: str
    exp: int
    iat: int
    extra: dict[str, Any] = {}


# ---------------------------------------------------------------------------
# Service
# ---------------------------------------------------------------------------


class AuthService:
    """
    Handles all credential validation and token management.

    This service is intended to be stateless — all state lives in the
    database or in the signed JWT itself.
    """

    async def authenticate_api_key(
        self,
        api_key: str,
        *,
        actor: str = "unknown",
        ip_address: str = "",
    ) -> bool:
        """
        Validate an API key and emit an audit event.

        Args:
            api_key: The raw API key from the request.
            actor: Human-readable identifier for the requester (for audit log).
            ip_address: Client IP address (for audit log).

        Returns:
            True if the key is valid.

        Raises:
            InvalidAPIKeyError: If the key is invalid.
        """
        # Import here to avoid circular dependency
        from app.services.audit_service import get_audit_service

        audit = get_audit_service()

        if not validate_api_key(api_key):
            await audit.record(
                action=AuditAction.AUTH_API_KEY_FAILURE,
                outcome=AuditOutcome.FAILURE,
                actor=actor,
                ip_address=ip_address,
            )
            raise InvalidAPIKeyError()

        await audit.record(
            action=AuditAction.AUTH_API_KEY_SUCCESS,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            ip_address=ip_address,
        )
        return True

    def issue_token_pair(
        self,
        subject: str,
        *,
        extra_claims: dict[str, Any] | None = None,
    ) -> OAuthTokenResponse:
        """
        Issue a new access + refresh token pair.

        Args:
            subject: The token subject (user ID, service account name, etc.).
            extra_claims: Optional claims to embed in the access token.

        Returns:
            An ``OAuthTokenResponse`` with signed tokens.
        """
        from app.config import settings

        access_token = create_access_token(subject, extra_claims=extra_claims)
        refresh_token = create_refresh_token(subject)
        expires_in = settings.jwt_access_token_expire_minutes * 60

        logger.info("auth.token_pair.issued", subject=subject)

        return OAuthTokenResponse(
            access_token=access_token,
            expires_in=expires_in,
            refresh_token=refresh_token,
        )

    def verify_access_token(self, token: str) -> TokenPayload:
        """
        Verify and decode a JWT access token.

        Args:
            token: Encoded JWT string.

        Returns:
            Parsed ``TokenPayload``.

        Raises:
            TokenExpiredError: If expired.
            InvalidTokenError: If malformed.
        """
        payload = decode_token(token)
        known_keys = {"sub", "type", "exp", "iat"}
        extra = {k: v for k, v in payload.items() if k not in known_keys}
        return TokenPayload(
            sub=payload["sub"],
            type=payload.get("type", "access"),
            exp=payload["exp"],
            iat=payload["iat"],
            extra=extra,
        )

    async def exchange_oauth_code(
        self,
        code: str,
        redirect_uri: str,
        *,
        integration: str,
    ) -> OAuthTokenResponse:
        """
        Exchange an OAuth authorization code for tokens.

        PLACEHOLDER — implement per-integration OAuth flows here.

        Args:
            code: The authorization code from the IdP callback.
            redirect_uri: The redirect URI registered with the IdP.
            integration: Which IdP to use (e.g. "azure", "google").

        Returns:
            ``OAuthTokenResponse`` containing the access token.

        Raises:
            AuthenticationError: If the code exchange fails.
        """
        # TODO: implement per-integration OAuth 2.0 code exchange
        # For Azure AD / Microsoft Graph, use MSAL:
        #   import msal
        #   app = msal.ConfidentialClientApplication(...)
        #   result = app.acquire_token_by_authorization_code(code, scopes=[...])
        raise AuthenticationError(
            f"OAuth code exchange for '{integration}' is not yet implemented."
        )


# ---------------------------------------------------------------------------
# Singleton / DI factory
# ---------------------------------------------------------------------------

_auth_service: AuthService | None = None


def get_auth_service() -> AuthService:
    """
    Return the singleton AuthService instance.

    Suitable for use as a FastAPI dependency: ``Depends(get_auth_service)``.
    """
    global _auth_service
    if _auth_service is None:
        _auth_service = AuthService()
    return _auth_service
