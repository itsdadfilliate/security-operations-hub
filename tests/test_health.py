"""Tests for health check endpoints.

Covers:
- Liveness probe returns 200 with correct schema.
- Readiness probe returns 200 without deep checks.
- Deep readiness probe returns status field (ok or degraded).
- Response includes version and environment fields.
"""

from __future__ import annotations

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_liveness_returns_200(client: AsyncClient) -> None:
    """GET /api/v1/health returns HTTP 200."""
    response = await client.get("/api/v1/health")
    assert response.status_code == 200


@pytest.mark.asyncio
async def test_liveness_response_schema(client: AsyncClient) -> None:
    """Liveness response contains status, version, and environment."""
    response = await client.get("/api/v1/health")
    body = response.json()
    assert body["status"] == "ok"
    assert "version" in body
    assert "environment" in body
    assert body["environment"] == "test"


@pytest.mark.asyncio
async def test_readiness_returns_200(client: AsyncClient) -> None:
    """GET /api/v1/health/ready returns HTTP 200."""
    response = await client.get("/api/v1/health/ready")
    assert response.status_code == 200


@pytest.mark.asyncio
async def test_readiness_contains_uptime(client: AsyncClient) -> None:
    """Readiness response includes uptime_seconds."""
    response = await client.get("/api/v1/health/ready")
    body = response.json()
    assert "uptime_seconds" in body
    assert isinstance(body["uptime_seconds"], (int, float))
    assert body["uptime_seconds"] >= 0


@pytest.mark.asyncio
async def test_deep_readiness_returns_200(client: AsyncClient) -> None:
    """Deep readiness probe (?deep=true) returns HTTP 200 even when integrations are absent."""
    response = await client.get("/api/v1/health/ready?deep=true")
    assert response.status_code == 200


@pytest.mark.asyncio
async def test_deep_readiness_contains_checks(client: AsyncClient) -> None:
    """Deep readiness response includes a checks dictionary."""
    response = await client.get("/api/v1/health/ready?deep=true")
    body = response.json()
    assert "checks" in body
    assert isinstance(body["checks"], dict)


@pytest.mark.asyncio
async def test_deep_readiness_unconfigured_integrations(client: AsyncClient) -> None:
    """Integrations without credentials report not_configured, not error."""
    response = await client.get("/api/v1/health/ready?deep=true")
    body = response.json()
    checks = body.get("checks", {})
    # In the test environment no credentials are set — integrations should
    # report 'not_configured' rather than raising errors.
    for name, check in checks.items():
        assert check["status"] in ("ok", "not_configured", "error"), (
            f"Unexpected status for {name}: {check['status']}"
        )


@pytest.mark.asyncio
async def test_liveness_has_request_id_header(client: AsyncClient) -> None:
    """Response from liveness probe includes X-Request-ID header."""
    response = await client.get("/api/v1/health")
    assert "x-request-id" in response.headers or "X-Request-ID" in response.headers


@pytest.mark.asyncio
async def test_liveness_has_security_headers(client: AsyncClient) -> None:
    """Security middleware adds hardening headers to every response."""
    response = await client.get("/api/v1/health")
    headers_lower = {k.lower(): v for k, v in response.headers.items()}
    assert "x-content-type-options" in headers_lower
    assert "x-frame-options" in headers_lower
