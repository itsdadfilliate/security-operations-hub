"""Pytest configuration and shared fixtures.

This module wires up:
- A test FastAPI application with overridden settings.
- An async HTTP test client via ``httpx.AsyncClient``.
- Mock integration clients so unit tests never hit external APIs.
- A pre-computed test API key for authenticated endpoint tests.
"""

from __future__ import annotations

import os
from collections.abc import AsyncGenerator
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

# ---------------------------------------------------------------------------
# Environment — set before importing the app so Settings reads test values.
# ---------------------------------------------------------------------------
os.environ.setdefault("APP_NAME", "cyberplatform-test")
os.environ.setdefault("APP_ENVIRONMENT", "test")
os.environ.setdefault("APP_VERSION", "0.0.0-test")
os.environ.setdefault("APP_LOG_LEVEL", "DEBUG")
os.environ.setdefault("APP_JSON_LOGS", "false")

# Use a fixed key so tests are deterministic.
_TEST_API_KEY = "cp_TESTapikey1234567890abcdefghijklmnopqrstuvwxyzABCD"
os.environ.setdefault("SECURITY_API_KEY", _TEST_API_KEY)
os.environ.setdefault("SECURITY_JWT_SECRET_KEY", "test-jwt-secret-key-not-for-production")

# Disable external integrations in tests unless explicitly enabled.
os.environ.setdefault("CF_API_TOKEN", "")
os.environ.setdefault("AZURE_CLIENT_ID", "")
os.environ.setdefault("HUNTRESS_API_KEY", "")
os.environ.setdefault("RUNZERO_API_KEY", "")
os.environ.setdefault("FRESHSERVICE_API_KEY", "")


# ---------------------------------------------------------------------------
# Application fixture
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def app():
    """Return the test FastAPI application instance."""
    # Clear settings cache so test env vars are picked up.
    from app.config import get_settings
    get_settings.cache_clear()

    from app.main import create_app
    return create_app()


# ---------------------------------------------------------------------------
# HTTP client fixtures
# ---------------------------------------------------------------------------


@pytest_asyncio.fixture
async def client(app) -> AsyncGenerator[AsyncClient, None]:
    """Unauthenticated async HTTP test client."""
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
    ) as ac:
        yield ac


@pytest_asyncio.fixture
async def auth_client(app) -> AsyncGenerator[AsyncClient, None]:
    """Authenticated async HTTP test client (carries the test API key)."""
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
        headers={"X-API-Key": _TEST_API_KEY},
    ) as ac:
        yield ac


# ---------------------------------------------------------------------------
# Shared constants
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def test_api_key() -> str:
    """Return the test API key value."""
    return _TEST_API_KEY


# ---------------------------------------------------------------------------
# Audit service mock
# ---------------------------------------------------------------------------


@pytest.fixture
def mock_audit_service():
    """Return a mock AuditService that records calls without side effects."""
    mock = AsyncMock()
    mock.record = AsyncMock(return_value=None)
    return mock


# ---------------------------------------------------------------------------
# Integration client mocks
# ---------------------------------------------------------------------------


@pytest.fixture
def mock_cloudflare_client():
    """Return a mock Cloudflare client."""
    mock = AsyncMock()
    mock.check_connectivity = AsyncMock(return_value=True)
    mock.list_zones = AsyncMock(return_value=[])
    mock.create_dns_record = AsyncMock()
    mock.delete_dns_record = AsyncMock(return_value=True)
    mock.block_ip = AsyncMock()
    mock.deploy_worker = AsyncMock()
    return mock


@pytest.fixture
def mock_graph_client():
    """Return a mock Microsoft Graph client."""
    mock = AsyncMock()
    mock.check_connectivity = AsyncMock(return_value=True)
    mock.list_users = AsyncMock(return_value=[])
    mock.get_user = AsyncMock()
    mock.list_devices = AsyncMock(return_value=[])
    mock.list_security_alerts = AsyncMock(return_value=[])
    return mock


@pytest.fixture
def mock_huntress_client():
    """Return a mock Huntress client."""
    mock = AsyncMock()
    mock.check_connectivity = AsyncMock(return_value=True)
    mock.list_incidents = AsyncMock(return_value=[])
    mock.get_incident = AsyncMock()
    mock.list_agents = AsyncMock(return_value=[])
    return mock


@pytest.fixture
def mock_runzero_client():
    """Return a mock runZero client."""
    mock = AsyncMock()
    mock.check_connectivity = AsyncMock(return_value=True)
    mock.list_assets = AsyncMock(return_value=[])
    mock.start_scan = AsyncMock()
    return mock


@pytest.fixture
def mock_freshservice_client():
    """Return a mock Freshservice client."""
    mock = AsyncMock()
    mock.check_connectivity = AsyncMock(return_value=True)
    mock.list_tickets = AsyncMock(return_value=[])
    mock.get_ticket = AsyncMock()
    mock.create_ticket = AsyncMock()
    mock.update_ticket = AsyncMock()
    return mock


# ---------------------------------------------------------------------------
# Webhook helpers
# ---------------------------------------------------------------------------


@pytest.fixture
def webhook_secret() -> str:
    """Return a stable webhook secret for signing test payloads."""
    return "test-webhook-secret-not-for-production"


@pytest.fixture
def sign_payload(webhook_secret: str):
    """Return a helper function that HMAC-signs a raw payload string."""
    import hashlib
    import hmac

    def _sign(payload: bytes | str) -> str:
        if isinstance(payload, str):
            payload = payload.encode()
        digest = hmac.new(webhook_secret.encode(), payload, hashlib.sha256).hexdigest()
        return f"sha256={digest}"

    return _sign
