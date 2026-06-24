# Architecture

## Overview

Cyberplatform is a Python / FastAPI service that acts as a **secure integration hub** for cybersecurity tooling. It provides:

- A unified REST API surface across multiple security products.
- Idempotent inbound webhook ingestion with per-vendor signature verification.
- A structured audit trail of every action taken by the platform.
- A modular integration layer that can be extended without modifying core services.

---

## High-level component diagram

```
                          ┌─────────────────────────────────┐
                          │        External Systems          │
                          │  Cloudflare · Huntress · runZero │
                          │  Freshservice · Microsoft Graph  │
                          └────────────┬────────────────────┘
                                       │  Webhooks + REST calls
                          ┌────────────▼────────────────────┐
                          │      Cloudflare Worker           │
                          │  Edge proxy, signature injection  │
                          │  Bot filtering, rate limiting     │
                          └────────────┬────────────────────┘
                                       │  HTTPS
                          ┌────────────▼────────────────────┐
                          │           Nginx                  │
                          │  TLS termination, rate limiting  │
                          │  Gzip, security headers          │
                          └────────────┬────────────────────┘
                                       │  HTTP/1.1 (local)
          ┌───────────────────────────▼──────────────────────────────┐
          │                   FastAPI Application                      │
          │                                                            │
          │  ┌──────────────────────────────────────────────────┐    │
          │  │                 Middleware Stack                   │    │
          │  │  SecurityHeaders → SlowAPI → RequestAudit         │    │
          │  └──────────────────────────────────────────────────┘    │
          │                                                            │
          │  ┌───────────────┐  ┌────────────────┐  ┌────────────┐  │
          │  │  API v1        │  │  Webhook       │  │  Health    │  │
          │  │  Routers       │  │  Ingestion     │  │  Probes    │  │
          │  └───────┬───────┘  └───────┬────────┘  └────────────┘  │
          │          │                  │                              │
          │  ┌───────▼──────────────────▼──────────────────────┐    │
          │  │                  Service Layer                    │    │
          │  │  AuditService · AuthService · WebhookService     │    │
          │  │  CloudflareService · GraphService · etc.         │    │
          │  └───────────────────────┬──────────────────────────┘    │
          │                          │                                │
          │  ┌───────────────────────▼──────────────────────────┐    │
          │  │              Integration Clients                   │    │
          │  │  BaseIntegrationClient (ABC)                      │    │
          │  │  ├── CloudflareClient                             │    │
          │  │  ├── MicrosoftGraphClient                        │    │
          │  │  ├── HuntressClient                              │    │
          │  │  ├── RunZeroClient                               │    │
          │  │  └── FreshserviceClient                          │    │
          │  └──────────────────────────────────────────────────┘    │
          └──────────────────────────────────────────────────────────┘
                          │                   │
               ┌──────────▼──────┐   ┌───────▼──────────┐
               │    Redis         │   │  Structured Logs  │
               │  (rate limit /  │   │  (stdout JSON →   │
               │   session store) │   │   SIEM / Splunk)  │
               └─────────────────┘   └──────────────────┘
```

---

## Directory layout

```
cyberplatform/
├── app/
│   ├── main.py                     # FastAPI factory, lifespan, middleware
│   ├── config.py                   # Pydantic-settings config aggregator
│   ├── dependencies.py             # Shared FastAPI dependency types
│   ├── api/
│   │   └── v1/
│   │       ├── router.py           # Aggregates all v1 endpoint routers
│   │       └── endpoints/
│   │           ├── health.py
│   │           ├── webhooks.py
│   │           ├── cloudflare.py
│   │           ├── microsoft_graph.py
│   │           ├── huntress.py
│   │           ├── runzero.py
│   │           ├── freshservice.py
│   │           └── audit.py
│   ├── core/
│   │   ├── exceptions.py           # Full exception hierarchy
│   │   ├── logging.py              # structlog JSON setup
│   │   ├── security.py             # HMAC, JWT, hashing utilities
│   │   └── rate_limiter.py         # slowapi Limiter instance
│   ├── integrations/
│   │   ├── base.py                 # BaseIntegrationClient ABC
│   │   ├── cloudflare/
│   │   │   ├── client.py
│   │   │   ├── models.py
│   │   │   └── service.py
│   │   ├── microsoft_graph/
│   │   ├── huntress/
│   │   ├── runzero/
│   │   └── freshservice/
│   ├── middleware/
│   │   ├── security_headers.py
│   │   ├── audit.py
│   │   ├── auth.py
│   │   └── rate_limit.py
│   ├── models/                     # Internal domain models
│   ├── schemas/                    # API request / response schemas
│   ├── services/
│   │   ├── audit_service.py
│   │   ├── auth_service.py
│   │   └── webhook_service.py
│   └── utils/
│       ├── http.py
│       ├── retry.py
│       └── sanitizer.py
├── workers/
│   ├── cloudflare_worker.js
│   └── wrangler.toml
├── deploy/
│   ├── nginx/nginx.conf
│   └── systemd/cyberplatform.service
├── tests/
├── scripts/
├── docs/
├── .github/workflows/
├── Dockerfile
├── docker-compose.yml
└── pyproject.toml
```

---

## Design principles

### 1. Modular integrations

Every external integration lives in its own subpackage under `app/integrations/`. Each package contains exactly three files:

| File | Responsibility |
|---|---|
| `client.py` | Raw HTTP calls, auth header injection, error mapping |
| `models.py` | Pydantic models matching the vendor's JSON schema |
| `service.py` | Business logic, audit emission, convenience helpers |

Adding a new integration requires creating a new subpackage and one `include_router` line in `app/api/v1/router.py`. No core files change.

### 2. Separated authentication

Authentication logic lives entirely in `app/middleware/auth.py` (FastAPI Security dependencies) and `app/services/auth_service.py`. Endpoints declare `dependencies=[Depends(require_api_key)]` — they never parse headers or tokens themselves.

### 3. Idempotent webhooks

`WebhookService.process()` performs:
1. **Signature verification** — per-vendor HMAC or bearer token check.
2. **Replay detection** — SHA-256 of the raw body is stored in an in-memory LRU set. Duplicate submissions within the TTL window are rejected with 400.
3. **Dispatch** — routed to a vendor-specific handler via `match/case`.
4. **Audit recording** — outcome written regardless of handler success/failure.

For production deployments replace the in-memory dedup store with Redis `SETNX` to survive restarts and support multiple replicas.

### 4. Retry handling

`app/utils/retry.py` provides `with_retry()` (decorator) and `retry_call()` (function). Both use `tenacity` with exponential back-off and retry only on transient errors (`IntegrationTimeoutError`, `IntegrationRateLimitError`, `ConnectionError`, `asyncio.TimeoutError`). Non-transient errors (401, 403, 404) propagate immediately.

### 5. Structured audit trail

Every service method calls `AuditService.record()` on both success and failure. The default backend emits a structured JSON log line and optionally forwards to a Splunk HEC endpoint. Swap the backend in `audit_service.py` without touching any service code.

### 6. Environment-driven configuration

All secrets and configuration are loaded from environment variables via `pydantic-settings`. No defaults for secrets exist — missing required credentials raise a validation error at startup, preventing silent misconfiguration.

---

## Authentication flows

### API key authentication

```
Client → X-API-Key: cp_<token>
       → FastAPI Security(APIKeyHeader)
       → require_api_key dependency
       → hmac.compare_digest(stored_hash, hash(token))
       → 200 / 401
```

### JWT bearer token

```
Client → POST /api/v1/auth/token (API key)
       ← { access_token, refresh_token }

Client → Authorization: Bearer <access_token>
       → require_jwt dependency
       → python-jose decode + claims validation
       → 200 / 401
```

### OAuth 2.0 (Microsoft Graph)

```
Platform startup
  → client_credentials grant
  → POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token
  ← { access_token, expires_in }
  → cached, auto-refreshed on expiry
```

---

## Adding a new integration

1. Create `app/integrations/<vendor>/` with `client.py`, `models.py`, `service.py`.
2. Follow the patterns in any existing integration (e.g. `huntress/`).
3. Add credentials to `.env.example` and `app/config.py`.
4. Create `app/api/v1/endpoints/<vendor>.py`.
5. Add `include_router(<vendor>.router)` in `app/api/v1/router.py`.
6. Add a `check_connectivity()` call in the health endpoint and `main.py` lifespan.
7. Add a mock fixture in `tests/conftest.py`.

That is the complete checklist — no core files require modification.

---

## Secrets management

| Environment | Recommended approach |
|---|---|
| Local development | `.env` file (git-ignored) |
| Docker / Compose | `docker secret` or env file via `env_file:` |
| Linux systemd | `/etc/cyberplatform/env` (mode 0600) |
| Kubernetes | `Secret` objects mounted as env vars |
| Cloud | AWS Secrets Manager / Azure Key Vault / GCP Secret Manager |

The `scripts/generate_api_key.py` utility generates cryptographically secure API keys and webhook secrets. Never commit real secrets to source control.
