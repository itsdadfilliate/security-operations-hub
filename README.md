# Cyberplatform

A production-grade cybersecurity automation and integration platform built with Python and FastAPI.

[![CI](https://github.com/your-org/cyberplatform/actions/workflows/ci.yml/badge.svg)](https://github.com/your-org/cyberplatform/actions/workflows/ci.yml)
[![Lint](https://github.com/your-org/cyberplatform/actions/workflows/lint.yml/badge.svg)](https://github.com/your-org/cyberplatform/actions/workflows/lint.yml)

---

## What it does

Cyberplatform provides a unified API surface for your security tooling:

| Integration | Capabilities |
|---|---|
| **Cloudflare** | Zone management, DNS records, IP blocking, Worker deployment |
| **Microsoft Graph** | Entra ID users/devices, Defender security alerts |
| **Huntress** | Incident reports, agent inventory, organizations |
| **runZero** | Asset discovery, site management, scan triggering |
| **Freshservice** | Ticket lifecycle, CMDB assets, security incident automation |

Plus a webhook ingestion layer that validates, deduplicates, and dispatches events from all vendors with a full structured audit trail.

---

## Quick start

```bash
# 1. Clone
git clone https://github.com/your-org/cyberplatform.git
cd cyberplatform

# 2. Configure
cp .env.example .env
# Edit .env — at minimum set SECURITY_API_KEY and SECURITY_JWT_SECRET_KEY

# 3. Generate an API key
python scripts/generate_api_key.py

# 4. Start with Docker Compose
docker compose up -d

# 5. Verify
curl http://localhost:8000/api/v1/health
```

---

## Documentation

| Document | Contents |
|---|---|
| [docs/architecture.md](docs/architecture.md) | System design, component diagram, design principles |
| [docs/api.md](docs/api.md) | Full API reference with request/response examples |
| [docs/deployment.md](docs/deployment.md) | Docker, Linux systemd, and Cloudflare Workers deployment |

Interactive API docs (development only): `http://localhost:8000/docs`

---

## Project structure

```
cyberplatform/
├── app/                    # FastAPI application
│   ├── main.py             # App factory, middleware, lifespan
│   ├── config.py           # Environment-driven configuration
│   ├── api/v1/             # Versioned API endpoints
│   ├── core/               # Exceptions, logging, security, rate limiting
│   ├── integrations/       # Vendor API clients (one package per vendor)
│   ├── middleware/         # Security headers, audit, auth, rate limit
│   ├── models/             # Internal domain models
│   ├── schemas/            # Pydantic request/response schemas
│   ├── services/           # Business logic (audit, auth, webhooks)
│   └── utils/              # HTTP client, retry, sanitization helpers
├── workers/                # Cloudflare Worker (edge proxy)
├── deploy/                 # nginx config, systemd unit file
├── tests/                  # Pytest test suite
├── scripts/                # Utility scripts (key generation, etc.)
├── docs/                   # Documentation
├── .github/workflows/      # CI/CD pipelines
├── Dockerfile
├── docker-compose.yml
└── pyproject.toml
```

---

## Development

```bash
# Install with dev extras
pip install -e ".[dev]"

# Run tests
pytest tests/ --asyncio-mode=auto -v

# Lint and format
ruff check .
ruff format .

# Type check
mypy app

# Generate an API key for local testing
python scripts/generate_api_key.py --prefix dev
```

---

## Adding an integration

1. Create `app/integrations/<vendor>/` with `client.py`, `models.py`, `service.py`.
2. Add credentials to `.env.example` and `app/config.py`.
3. Create `app/api/v1/endpoints/<vendor>.py`.
4. Register the router in `app/api/v1/router.py`.
5. Add connectivity check in `app/api/v1/endpoints/health.py` and `app/main.py`.
6. Add a mock fixture in `tests/conftest.py`.

No core files need modification. See [docs/architecture.md](docs/architecture.md) for the complete guide.

---

## Security

- All secrets are environment-variable driven — never hardcoded.
- API key comparison uses `hmac.compare_digest` (constant-time).
- Webhook signatures are verified with HMAC-SHA256 before processing.
- Replay detection prevents duplicate webhook events.
- Security response headers are applied by middleware to every response.
- Input sanitization is applied to all external data via `app/utils/sanitizer.py`.
- Rate limiting is applied at the edge (Cloudflare), Nginx, and application layers.
- The application runs as a non-root user in Docker and as a system user on Linux.

To report a security vulnerability, email security@example.com. Do not open a public issue.

---

## License

MIT — see `LICENSE` for details.
