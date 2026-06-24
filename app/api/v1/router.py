"""API v1 router.

Aggregates all v1 endpoint routers under the ``/api/v1`` prefix.
Adding a new integration requires only one additional ``include_router`` call
here — no changes to the main application factory are needed.
"""

from __future__ import annotations

from fastapi import APIRouter

from app.api.v1.endpoints import (
    audit,
    cloudflare,
    freshservice,
    health,
    huntress,
    microsoft_graph,
    runzero,
    webhooks,
)

# Root v1 router — mounted at /api/v1 in main.py
api_v1_router = APIRouter()

# Health / readiness probes (no auth, no prefix)
api_v1_router.include_router(health.router)

# Webhook ingestion (per-vendor signature auth)
api_v1_router.include_router(webhooks.router)

# Integration endpoints (API key required — enforced per-router)
api_v1_router.include_router(cloudflare.router)
api_v1_router.include_router(microsoft_graph.router)
api_v1_router.include_router(huntress.router)
api_v1_router.include_router(runzero.router)
api_v1_router.include_router(freshservice.router)

# Platform management
api_v1_router.include_router(audit.router)
