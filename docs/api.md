# API Reference

Base URL: `https://api.example.com/api/v1`

Interactive documentation (non-production only): `/docs` (Swagger UI) and `/redoc`.

---

## Authentication

All endpoints except health probes and webhook ingestion require an API key.

### API key

Pass the key in the `X-API-Key` request header:

```http
GET /api/v1/cloudflare/zones HTTP/1.1
Host: api.example.com
X-API-Key: cp_YourApiKeyHere
```

Generate a key with:

```bash
python scripts/generate_api_key.py --prefix myservice
```

Store the output value as `SECURITY_API_KEY` in your environment.

### JWT bearer token (optional)

Exchange an API key for a short-lived JWT:

```http
POST /api/v1/auth/token
Content-Type: application/json

{ "api_key": "cp_YourApiKeyHere" }
```

Response:

```json
{
  "access_token": "<jwt>",
  "refresh_token": "<jwt>",
  "token_type": "bearer",
  "expires_in": 3600
}
```

Subsequent requests:

```http
Authorization: Bearer <access_token>
```

---

## Common response envelope

### Success

```json
{
  "message": "Human-readable result",
  "data": { ... }
}
```

### Error

```json
{
  "error": "ExceptionClassName",
  "message": "Human-readable description",
  "details": { ... }
}
```

### Paginated

```json
{
  "items": [ ... ],
  "total": 142,
  "page": 1,
  "page_size": 50,
  "pages": 3
}
```

---

## Health

### `GET /health`

Liveness probe. Always returns 200 while the process is alive.

**Response 200:**
```json
{
  "status": "ok",
  "version": "1.0.0",
  "environment": "production"
}
```

### `GET /health/ready?deep=true`

Readiness probe. With `deep=true` pings all configured integration clients.

**Response 200:**
```json
{
  "status": "ok",
  "version": "1.0.0",
  "environment": "production",
  "uptime_seconds": 3612.4,
  "checks": {
    "cloudflare": { "status": "ok" },
    "microsoft_graph": { "status": "ok" },
    "huntress": { "status": "not_configured" },
    "runzero": { "status": "ok" },
    "freshservice": { "status": "ok" }
  }
}
```

`status` is `ok` if all configured integrations pass, `degraded` if any fail.

---

## Webhooks

Webhook endpoints accept `POST` with a JSON body. Signature headers are validated per-vendor. All endpoints return `202 Accepted` on success.

| Endpoint | Vendor | Signature Header |
|---|---|---|
| `POST /webhooks/cloudflare` | Cloudflare | `CF-Webhook-Auth` |
| `POST /webhooks/huntress` | Huntress EDR | `X-Huntress-Signature` |
| `POST /webhooks/runzero` | runZero | `X-RunZero-Signature` |
| `POST /webhooks/freshservice` | Freshservice | `X-Freshservice-Signature` |
| `POST /webhooks/internal` | Internal (API key) | `X-API-Key` |

**Success 202:**
```json
{
  "event_id": "uuid",
  "source": "huntress",
  "status": "received",
  "received_at": "2024-01-15T10:30:00Z"
}
```

**Error 400 (bad signature):**
```json
{ "detail": "Invalid webhook signature" }
```

**Error 400 (replay):**
```json
{ "detail": "Duplicate event rejected" }
```

---

## Cloudflare

All Cloudflare endpoints require `X-API-Key`.

### `GET /cloudflare/zones`

List all Cloudflare zones.

**Response 200:** `ZoneResponse[]`

### `GET /cloudflare/zones/{zone_id}/dns`

List DNS records. Optional `?record_type=A` filter.

### `POST /cloudflare/zones/{zone_id}/dns`

Create a DNS record.

**Request body:**
```json
{
  "type": "A",
  "name": "subdomain.example.com",
  "content": "192.0.2.1",
  "ttl": 300,
  "proxied": false
}
```

### `DELETE /cloudflare/zones/{zone_id}/dns/{record_id}`

Delete a DNS record. Returns `204 No Content`.

### `POST /cloudflare/zones/{zone_id}/block-ip`

Block an IP or CIDR range via firewall rule.

**Request body:**
```json
{
  "ip_or_cidr": "198.51.100.0/24",
  "notes": "Blocked due to brute-force attempt"
}
```

### `POST /cloudflare/workers/{script_name}`

Deploy a Cloudflare Worker script.

**Request body:**
```json
{
  "account_id": "your-account-id",
  "script": "export default { async fetch(req) { return new Response('ok'); } }"
}
```

---

## Microsoft Graph

### `GET /graph/users`

List Entra ID users. Supports `?$filter=` and `?$select=` OData parameters.

### `GET /graph/users/{user_id}`

Get a single user by object ID or UPN.

### `GET /graph/devices`

List Entra ID registered devices.

### `GET /graph/security/alerts`

List security alerts from Microsoft Defender / Sentinel.

Query parameters:
- `severity`: `low | medium | high | informational`
- `status`: `newAlert | inProgress | resolved`
- `top`: max results (1–1000, default 100)

---

## Huntress

### `GET /huntress/incidents`

List incident reports. Optional `?status=open|closed|in_progress`.

### `GET /huntress/incidents/{incident_id}`

Get a single incident by ID.

### `GET /huntress/agents`

List endpoint agents. Optional `?organization_id=<id>`.

### `GET /huntress/organizations`

List all Huntress organizations.

---

## runZero

### `GET /runzero/assets`

List discovered assets. Optional `?search=os:windows alive:t` (runZero query syntax).

### `GET /runzero/assets/{asset_id}`

Get full asset details.

### `GET /runzero/sites`

List site definitions.

### `GET /runzero/scans`

List scan tasks.

### `POST /runzero/scans?site_id={id}`

Trigger a new scan. Returns `202 Accepted`.

---

## Freshservice

### `GET /freshservice/tickets`

List tickets. Supports `?page=1&per_page=30`.

### `GET /freshservice/tickets/{ticket_id}`

Get a single ticket.

### `POST /freshservice/tickets`

Create a ticket.

**Request body:**
```json
{
  "subject": "VPN access request",
  "description": "<p>User needs VPN access for remote work.</p>",
  "email": "user@example.com",
  "priority": 2,
  "type": "Service Request",
  "tags": ["vpn", "access"]
}
```

### `PATCH /freshservice/tickets/{ticket_id}`

Partially update a ticket (e.g. `{"status": 3}`).

### `POST /freshservice/tickets/{ticket_id}/notes`

Add a note.

**Request body:** `{"body": "<p>Note text</p>", "private": true}`

### `POST /freshservice/security-incidents`

Convenience endpoint for automated SOC workflows.

**Request body:**
```json
{
  "title": "Suspicious login from unknown IP",
  "description": "<p>Alert details...</p>",
  "priority": 3,
  "email": "soc@example.com",
  "tags": ["phishing", "automated"]
}
```

---

## Audit

### `GET /audit/events`

Query the audit trail.

Query parameters:
- `actor` — filter by actor identity
- `action` — filter by action type (see `/audit/actions`)
- `outcome` — `success | failure | partial`
- `resource_prefix` — e.g. `cloudflare:`
- `since` / `until` — ISO-8601 timestamps
- `page` / `page_size`

**Note:** In the default deployment this returns an empty result set. Connect to a SIEM or audit database to enable real queries.

### `GET /audit/actions`

Return all valid audit action enum values.

### `GET /audit/summary`

Return aggregate event counts. Intended for dashboard widgets.

---

## Rate limits

Rate limiting is applied at multiple layers:

| Layer | Default |
|---|---|
| Cloudflare edge | Configurable per zone |
| Nginx | 100 req/s per IP (burst 200) |
| Application (SlowAPI) | Configurable via `RATE_LIMIT_*` env vars |

On limit exceeded the response is `429 Too Many Requests` with a `Retry-After` header.

---

## Error codes

| HTTP | Meaning |
|---|---|
| 400 | Bad request, validation failure, or bad webhook signature |
| 401 | Missing or invalid API key / JWT |
| 403 | Authenticated but not authorised |
| 404 | Resource not found |
| 422 | Request body validation failure |
| 429 | Rate limit exceeded |
| 502 | Upstream integration error |
| 503 | Integration not configured |
| 500 | Unexpected internal error |

All error responses follow the envelope format: `{"error": "...", "message": "...", "details": {...}}`.
