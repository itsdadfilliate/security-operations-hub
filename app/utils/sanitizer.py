"""
app/utils/sanitizer.py
======================
Input sanitization helpers.

All data entering the platform from external sources (webhook payloads,
API responses, user inputs) should be passed through these utilities
before use in queries, log messages, or forwarding to downstream systems.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any


# ---------------------------------------------------------------------------
# String sanitization
# ---------------------------------------------------------------------------

# Characters that are safe in identifiers, names, and log values
_SAFE_IDENTIFIER_RE = re.compile(r"[^a-zA-Z0-9_\-.]")

# URL allowlist — restrict to http(s) URLs
_SAFE_URL_RE = re.compile(r"^https?://[^\s<>\"']+$", re.IGNORECASE)

# IP address patterns
_IPV4_RE = re.compile(
    r"^((25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(25[0-5]|2[0-4]\d|[01]?\d\d?)$"
)
_IPV6_RE = re.compile(r"^[0-9a-fA-F:]+$")


def sanitize_string(
    value: str,
    *,
    max_length: int = 1024,
    strip_control_chars: bool = True,
) -> str:
    """
    Sanitize a generic string value for safe use in log messages and responses.

    - Strips leading/trailing whitespace.
    - Removes or replaces dangerous Unicode control characters.
    - Truncates to ``max_length``.

    Args:
        value: Raw input string.
        max_length: Maximum allowed length after sanitization.
        strip_control_chars: Remove Unicode control characters.

    Returns:
        Sanitized string.
    """
    if not isinstance(value, str):
        value = str(value)

    # Normalize unicode (NFC form)
    value = unicodedata.normalize("NFC", value)

    # Strip control characters (category "C" in Unicode)
    if strip_control_chars:
        value = "".join(
            ch for ch in value if unicodedata.category(ch)[0] not in ("C",) or ch in ("\n", "\t")
        )

    value = value.strip()

    if len(value) > max_length:
        value = value[:max_length]

    return value


def sanitize_identifier(value: str, *, max_length: int = 128) -> str:
    """
    Sanitize a string for use as an identifier (resource name, key, tag).

    Replaces any character that is not alphanumeric, underscore, hyphen,
    or period with an underscore.

    Args:
        value: Raw identifier string.
        max_length: Maximum allowed length.

    Returns:
        Sanitized identifier string.
    """
    value = sanitize_string(value, max_length=max_length)
    return _SAFE_IDENTIFIER_RE.sub("_", value)


def sanitize_url(value: str) -> str:
    """
    Validate and sanitize a URL string.

    Args:
        value: Raw URL string.

    Returns:
        Sanitized URL.

    Raises:
        ValueError: If the URL does not match the safe URL pattern.
    """
    cleaned = sanitize_string(value, max_length=2048, strip_control_chars=True)
    if not _SAFE_URL_RE.match(cleaned):
        raise ValueError(f"Invalid or unsafe URL: {cleaned[:50]!r}")
    return cleaned


def sanitize_ip_address(value: str) -> str:
    """
    Validate and return a sanitized IP address string.

    Args:
        value: Raw IP address string (IPv4 or IPv6).

    Returns:
        Validated IP address string.

    Raises:
        ValueError: If the value is not a valid IP address.
    """
    cleaned = sanitize_string(value, max_length=45, strip_control_chars=True)
    if _IPV4_RE.match(cleaned) or _IPV6_RE.match(cleaned):
        return cleaned
    raise ValueError(f"Invalid IP address: {cleaned!r}")


# ---------------------------------------------------------------------------
# Dict / payload sanitization
# ---------------------------------------------------------------------------

# Keys whose values should be redacted in logs / audit events
_SENSITIVE_KEYS = frozenset(
    {
        "password",
        "secret",
        "api_key",
        "api_secret",
        "token",
        "access_token",
        "refresh_token",
        "client_secret",
        "authorization",
        "x-api-key",
        "webhook_secret",
        "private_key",
        "credential",
        "credentials",
        "ssn",
        "credit_card",
    }
)

_REDACTED = "[REDACTED]"


def redact_sensitive(data: Any, *, depth: int = 0, max_depth: int = 10) -> Any:  # noqa: ANN401
    """
    Recursively traverse a dict/list and redact values whose keys
    appear in the sensitive-key list.

    Args:
        data: The data structure to traverse (dict, list, or scalar).
        depth: Current recursion depth (used internally).
        max_depth: Maximum recursion depth to prevent DoS on deeply nested data.

    Returns:
        A new data structure with sensitive values replaced by ``"[REDACTED]"``.
    """
    if depth > max_depth:
        return data

    if isinstance(data, dict):
        return {
            k: _REDACTED if k.lower() in _SENSITIVE_KEYS else redact_sensitive(v, depth=depth + 1)
            for k, v in data.items()
        }

    if isinstance(data, list):
        return [redact_sensitive(item, depth=depth + 1) for item in data]

    return data


def sanitize_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """
    Sanitize an inbound JSON payload.

    - Redacts sensitive keys.
    - Sanitizes string values at the top level.

    Args:
        payload: Raw parsed JSON dictionary.

    Returns:
        Sanitized copy of the payload.
    """
    redacted = redact_sensitive(payload)
    return {
        k: sanitize_string(v) if isinstance(v, str) else v
        for k, v in redacted.items()
    }
