"""
app/core/exceptions.py
======================
Custom exception hierarchy for the platform.

Each exception maps cleanly to an HTTP status code and a machine-readable
error code so clients receive consistent, actionable error responses.

Usage:
    raise IntegrationError("Cloudflare", "Zone not found", status_code=404)
"""

from __future__ import annotations

from typing import Any


class CyberPlatformError(Exception):
    """Base exception for all platform errors."""

    status_code: int = 500
    error_code: str = "INTERNAL_ERROR"

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        error_code: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        if status_code is not None:
            self.status_code = status_code
        if error_code is not None:
            self.error_code = error_code
        self.details: dict[str, Any] = details or {}

    def to_dict(self) -> dict[str, Any]:
        """Serialize exception for API error response body."""
        return {
            "error": self.error_code,
            "message": self.message,
            "details": self.details,
        }


# ---------------------------------------------------------------------------
# Authentication & Authorization
# ---------------------------------------------------------------------------


class AuthenticationError(CyberPlatformError):
    """Raised when a request cannot be authenticated."""

    status_code = 401
    error_code = "AUTHENTICATION_FAILED"


class AuthorizationError(CyberPlatformError):
    """Raised when an authenticated request lacks permission."""

    status_code = 403
    error_code = "AUTHORIZATION_DENIED"


class InvalidAPIKeyError(AuthenticationError):
    """Raised when an API key is missing or invalid."""

    error_code = "INVALID_API_KEY"

    def __init__(self) -> None:
        super().__init__("Invalid or missing API key.")


class InvalidTokenError(AuthenticationError):
    """Raised when a JWT token is missing, expired, or malformed."""

    error_code = "INVALID_TOKEN"


class TokenExpiredError(InvalidTokenError):
    """Raised specifically when a JWT token has expired."""

    error_code = "TOKEN_EXPIRED"


# ---------------------------------------------------------------------------
# Request validation
# ---------------------------------------------------------------------------


class ValidationError(CyberPlatformError):
    """Raised when request data fails validation."""

    status_code = 422
    error_code = "VALIDATION_ERROR"


class WebhookSignatureError(CyberPlatformError):
    """Raised when a webhook payload signature is invalid or missing."""

    status_code = 401
    error_code = "WEBHOOK_SIGNATURE_INVALID"


class WebhookReplayError(CyberPlatformError):
    """Raised when a webhook delivery is detected as a replay attack."""

    status_code = 400
    error_code = "WEBHOOK_REPLAY_DETECTED"


# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------


class RateLimitError(CyberPlatformError):
    """Raised when a client exceeds the configured rate limit."""

    status_code = 429
    error_code = "RATE_LIMIT_EXCEEDED"


# ---------------------------------------------------------------------------
# Integration errors
# ---------------------------------------------------------------------------


class IntegrationError(CyberPlatformError):
    """Base class for errors originating from external integrations."""

    status_code = 502
    error_code = "INTEGRATION_ERROR"

    def __init__(
        self,
        integration: str,
        message: str,
        *,
        status_code: int | None = None,
        upstream_status: int | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            f"[{integration}] {message}",
            status_code=status_code,
            details=details or {},
        )
        self.integration = integration
        if upstream_status is not None:
            self.details["upstream_status"] = upstream_status


class IntegrationAuthError(IntegrationError):
    """Raised when an integration credential is rejected by the upstream API."""

    status_code = 502
    error_code = "INTEGRATION_AUTH_FAILED"


class IntegrationNotConfiguredError(IntegrationError):
    """Raised when required credentials for an integration are absent."""

    status_code = 503
    error_code = "INTEGRATION_NOT_CONFIGURED"

    def __init__(self, integration: str) -> None:
        super().__init__(
            integration,
            f"Integration '{integration}' is not configured. "
            "Check environment variables.",
        )


class IntegrationTimeoutError(IntegrationError):
    """Raised when an upstream API call times out."""

    status_code = 504
    error_code = "INTEGRATION_TIMEOUT"


class IntegrationRateLimitError(IntegrationError):
    """Raised when an upstream API returns 429 Too Many Requests."""

    status_code = 429
    error_code = "INTEGRATION_RATE_LIMITED"


# ---------------------------------------------------------------------------
# Not found
# ---------------------------------------------------------------------------


class NotFoundError(CyberPlatformError):
    """Raised when a requested resource does not exist."""

    status_code = 404
    error_code = "NOT_FOUND"


# ---------------------------------------------------------------------------
# Conflict / idempotency
# ---------------------------------------------------------------------------


class ConflictError(CyberPlatformError):
    """Raised when an operation conflicts with existing state."""

    status_code = 409
    error_code = "CONFLICT"


class DuplicateEventError(ConflictError):
    """Raised when an idempotency check detects a duplicate event."""

    error_code = "DUPLICATE_EVENT"
