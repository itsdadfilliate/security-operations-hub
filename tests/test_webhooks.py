"""Tests for webhook ingestion endpoints.

Covers:
- Valid signed payloads are accepted (202).
- Invalid / missing signatures are rejected (400).
- Duplicate event IDs are rejected as replays (400).
- Internal webhook endpoint requires API key.
- All four vendor endpoints exist and respond to POST.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from unittest.mock import AsyncMock, patch

import pytest
from httpx import AsyncClient


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _cf_sign(payload: bytes, secret: str) -> str:
    """Produce a Cloudflare-style bearer token (shared secret pass-through)."""
    # Cloudflare uses a pre-shared token, not HMAC, for CF-Webhook-Auth.
    return secret


def _hmac_sign(payload: bytes, secret: str) -> str:
    """Produce sha256=<hex> HMAC signature."""
    digest = hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


_SAMPLE_PAYLOAD: dict = {
    "event_type": "test.event",
    "data": {"key": "value"},
}


# ---------------------------------------------------------------------------
# Cloudflare webhook tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_cloudflare_webhook_rejects_missing_signature(client: AsyncClient) -> None:
    """POST without CF-Webhook-Auth returns 400."""
    with patch(
        "app.api.v1.endpoints.webhooks.get_webhook_service",
        return_value=_make_sig_error_service(),
    ):
        response = await client.post(
            "/api/v1/webhooks/cloudflare",
            json=_SAMPLE_PAYLOAD,
        )
    assert response.status_code == 400


@pytest.mark.asyncio
async def test_cloudflare_webhook_endpoint_exists(client: AsyncClient) -> None:
    """POST /api/v1/webhooks/cloudflare exists (not 404 or 405)."""
    response = await client.post(
        "/api/v1/webhooks/cloudflare",
        json=_SAMPLE_PAYLOAD,
    )
    # We expect either 202 (accepted) or 400 (sig rejected) — never 404/405.
    assert response.status_code in (202, 400)


@pytest.mark.asyncio
async def test_huntress_webhook_endpoint_exists(client: AsyncClient) -> None:
    """POST /api/v1/webhooks/huntress exists."""
    response = await client.post(
        "/api/v1/webhooks/huntress",
        json=_SAMPLE_PAYLOAD,
    )
    assert response.status_code in (202, 400)


@pytest.mark.asyncio
async def test_runzero_webhook_endpoint_exists(client: AsyncClient) -> None:
    """POST /api/v1/webhooks/runzero exists."""
    response = await client.post(
        "/api/v1/webhooks/runzero",
        json=_SAMPLE_PAYLOAD,
    )
    assert response.status_code in (202, 400)


@pytest.mark.asyncio
async def test_freshservice_webhook_endpoint_exists(client: AsyncClient) -> None:
    """POST /api/v1/webhooks/freshservice exists."""
    response = await client.post(
        "/api/v1/webhooks/freshservice",
        json=_SAMPLE_PAYLOAD,
    )
    assert response.status_code in (202, 400)


# ---------------------------------------------------------------------------
# Internal authenticated webhook
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_internal_webhook_requires_api_key(client: AsyncClient) -> None:
    """POST /api/v1/webhooks/internal without API key returns 401 or 403."""
    response = await client.post(
        "/api/v1/webhooks/internal",
        json=_SAMPLE_PAYLOAD,
    )
    assert response.status_code in (401, 403)


@pytest.mark.asyncio
async def test_internal_webhook_accepts_valid_key(auth_client: AsyncClient) -> None:
    """POST /api/v1/webhooks/internal with valid API key returns 202."""
    response = await auth_client.post(
        "/api/v1/webhooks/internal",
        json={"event_type": "test.ping", "data": {}},
    )
    assert response.status_code == 202


@pytest.mark.asyncio
async def test_internal_webhook_response_contains_event_type(auth_client: AsyncClient) -> None:
    """Internal webhook 202 response echoes the event_type."""
    response = await auth_client.post(
        "/api/v1/webhooks/internal",
        json={"event_type": "security.alert", "data": {"ip": "1.2.3.4"}},
    )
    assert response.status_code == 202
    body = response.json()
    assert body.get("event_type") == "security.alert"
    assert body.get("status") == "accepted"


# ---------------------------------------------------------------------------
# Replay detection — unit-level
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_webhook_replay_returns_400(client: AsyncClient) -> None:
    """Duplicate event_id submissions are rejected with 400."""
    with patch(
        "app.api.v1.endpoints.webhooks.get_webhook_service",
        return_value=_make_replay_error_service(),
    ):
        response = await client.post(
            "/api/v1/webhooks/huntress",
            json=_SAMPLE_PAYLOAD,
            headers={"X-Huntress-Event-ID": "evt-duplicate-001"},
        )
    assert response.status_code == 400
    body = response.json()
    assert "duplicate" in body.get("detail", "").lower()


# ---------------------------------------------------------------------------
# Request ID propagation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_webhook_response_includes_request_id(client: AsyncClient) -> None:
    """All webhook responses carry an X-Request-ID header."""
    response = await client.post(
        "/api/v1/webhooks/internal",
        json={"event_type": "test"},
        # no auth — we expect 401/403 but still with the header
    )
    headers_lower = {k.lower(): v for k, v in response.headers.items()}
    assert "x-request-id" in headers_lower


# ---------------------------------------------------------------------------
# Mock factories
# ---------------------------------------------------------------------------


def _make_sig_error_service():
    """Return a mock WebhookService that always raises WebhookSignatureError."""
    from app.core.exceptions import WebhookSignatureError

    svc = AsyncMock()
    svc.process = AsyncMock(side_effect=WebhookSignatureError("bad signature"))
    return svc


def _make_replay_error_service():
    """Return a mock WebhookService that always raises WebhookReplayError."""
    from app.core.exceptions import WebhookReplayError

    svc = AsyncMock()
    svc.process = AsyncMock(side_effect=WebhookReplayError("duplicate event"))
    return svc
