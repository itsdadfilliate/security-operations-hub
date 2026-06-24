"""
app/core/security.py
====================
Security primitives: API key validation, JWT issuance/verification,
HMAC webhook signature verification, and secure token generation.

This module is intentionally free of HTTP/FastAPI concerns — it deals
only with cryptographic operations so it can be tested in isolation.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from jose import ExpiredSignatureError, JWTError, jwt
from passlib.context import CryptContext

from app.config import settings
from app.core.exceptions import (
    InvalidAPIKeyError,
    InvalidTokenError,
    TokenExpiredError,
    WebhookReplayError,
    WebhookSignatureError,
)
from app.core.logging import get_logger

logger = get_logger(__name__)

# ---------------------------------------------------------------------------
# Password hashing context (for any future user accounts feature)
# ---------------------------------------------------------------------------
_pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


# ---------------------------------------------------------------------------
# API Key validation
# ---------------------------------------------------------------------------


def validate_api_key(api_key: str) -> bool:
    """
    Return True if the provided API key is in the configured valid key set.

    Uses ``hmac.compare_digest`` to prevent timing-based side-channel attacks.

    Args:
        api_key: The raw API key string from the request header.

    Returns:
        True if valid, False otherwise.
    """
    valid_keys = settings.valid_api_keys
    if not valid_keys:
        logger.warning("security.no_api_keys_configured")
        return False

    for valid_key in valid_keys:
        if hmac.compare_digest(valid_key.encode(), api_key.encode()):
            return True
    return False


def assert_api_key(api_key: str) -> None:
    """
    Validate API key, raising ``InvalidAPIKeyError`` on failure.

    Args:
        api_key: The raw API key string.

    Raises:
        InvalidAPIKeyError: If the key is invalid or missing.
    """
    if not validate_api_key(api_key):
        logger.warning("security.invalid_api_key_attempt")
        raise InvalidAPIKeyError()


# ---------------------------------------------------------------------------
# JWT utilities
# ---------------------------------------------------------------------------

_JWT_ALGORITHM = settings.jwt_algorithm


def create_access_token(
    subject: str,
    *,
    extra_claims: dict[str, Any] | None = None,
    expires_delta: timedelta | None = None,
) -> str:
    """
    Create a signed JWT access token.

    Args:
        subject: The token subject (e.g. user ID or service name).
        extra_claims: Optional additional claims to embed in the token.
        expires_delta: Custom expiry; defaults to ``JWT_ACCESS_TOKEN_EXPIRE_MINUTES``.

    Returns:
        Encoded JWT string.
    """
    now = datetime.now(tz=timezone.utc)
    if expires_delta is None:
        expires_delta = timedelta(minutes=settings.jwt_access_token_expire_minutes)
    expire = now + expires_delta

    payload: dict[str, Any] = {
        "sub": subject,
        "iat": now,
        "exp": expire,
        "type": "access",
    }
    if extra_claims:
        payload.update(extra_claims)

    return jwt.encode(payload, settings.secret_key, algorithm=_JWT_ALGORITHM)


def create_refresh_token(subject: str) -> str:
    """
    Create a signed JWT refresh token.

    Args:
        subject: The token subject.

    Returns:
        Encoded JWT string.
    """
    now = datetime.now(tz=timezone.utc)
    expire = now + timedelta(days=settings.jwt_refresh_token_expire_days)

    payload: dict[str, Any] = {
        "sub": subject,
        "iat": now,
        "exp": expire,
        "type": "refresh",
    }
    return jwt.encode(payload, settings.secret_key, algorithm=_JWT_ALGORITHM)


def decode_token(token: str) -> dict[str, Any]:
    """
    Decode and verify a JWT token.

    Args:
        token: The encoded JWT string.

    Returns:
        Decoded payload dictionary.

    Raises:
        TokenExpiredError: If the token has expired.
        InvalidTokenError: If the token is malformed or signature is invalid.
    """
    try:
        payload: dict[str, Any] = jwt.decode(
            token,
            settings.secret_key,
            algorithms=[_JWT_ALGORITHM],
        )
        return payload
    except ExpiredSignatureError:
        raise TokenExpiredError("Access token has expired.")
    except JWTError as exc:
        raise InvalidTokenError(f"Token verification failed: {exc}") from exc


# ---------------------------------------------------------------------------
# Webhook signature verification
# ---------------------------------------------------------------------------


def verify_webhook_signature(
    payload: bytes,
    signature_header: str,
    secret: str,
    *,
    algorithm: str = "sha256",
    max_age_seconds: int = 300,
    timestamp_header: str | None = None,
) -> None:
    """
    Verify an HMAC webhook signature.

    Supports both simple ``sha256=<hex>`` signatures and timestamp-prefixed
    signatures used by some vendors (e.g. ``t=<ts>,v1=<hex>``).

    Args:
        payload: Raw request body bytes.
        signature_header: Value of the signature header (e.g. ``X-Signature``).
        secret: The shared secret to verify against.
        algorithm: Hash algorithm (default: sha256).
        max_age_seconds: Maximum age of a signed request to prevent replays.
        timestamp_header: If provided, parse timestamp from this header value
                          and enforce ``max_age_seconds``.

    Raises:
        WebhookSignatureError: If the signature does not match.
        WebhookReplayError: If the timestamp indicates a replay.
    """
    if not secret:
        raise WebhookSignatureError("Webhook secret is not configured.")

    # -------------------------------------------------------------------------
    # Parse signature — support both "sha256=<hex>" and "<hex>" formats
    # -------------------------------------------------------------------------
    sig_value = signature_header.strip()
    if sig_value.startswith(f"{algorithm}="):
        sig_value = sig_value[len(algorithm) + 1 :]

    # -------------------------------------------------------------------------
    # Replay protection via timestamp
    # -------------------------------------------------------------------------
    if timestamp_header is not None:
        try:
            ts = int(timestamp_header)
        except ValueError as exc:
            raise WebhookSignatureError("Invalid timestamp in webhook header.") from exc

        age = int(time.time()) - ts
        if abs(age) > max_age_seconds:
            raise WebhookReplayError(
                f"Webhook timestamp is {age}s old (max allowed: {max_age_seconds}s)."
            )
        # Include timestamp in signed payload (Stripe-style)
        signed_payload = f"{timestamp_header}.".encode() + payload
    else:
        signed_payload = payload

    # -------------------------------------------------------------------------
    # Compute expected signature
    # -------------------------------------------------------------------------
    expected = hmac.new(
        secret.encode(),
        signed_payload,
        digestmod=getattr(hashlib, algorithm),
    ).hexdigest()

    if not hmac.compare_digest(expected, sig_value):
        raise WebhookSignatureError("Webhook signature verification failed.")


# ---------------------------------------------------------------------------
# Secure token generation
# ---------------------------------------------------------------------------


def generate_api_key(prefix: str = "cp") -> str:
    """
    Generate a cryptographically secure API key.

    Format: ``<prefix>_<32-byte-urlsafe-base64>``

    Args:
        prefix: Short human-readable prefix to identify the key origin.

    Returns:
        A secure, URL-safe API key string.
    """
    token = secrets.token_urlsafe(32)
    return f"{prefix}_{token}"


def generate_webhook_secret() -> str:
    """Generate a secure random secret suitable for HMAC webhook signing."""
    return secrets.token_hex(32)


# ---------------------------------------------------------------------------
# Password helpers (for any user-authentication feature)
# ---------------------------------------------------------------------------


def hash_password(plain_password: str) -> str:
    """Return a bcrypt hash of the given plaintext password."""
    return _pwd_context.hash(plain_password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Return True if plaintext matches the bcrypt hash."""
    return _pwd_context.verify(plain_password, hashed_password)
