# Deployment Guide

This document covers three deployment targets:

1. **Docker / Docker Compose** — recommended for development and single-server production.
2. **Linux systemd** — bare-metal or VM production deployments.
3. **Cloudflare Workers** — edge gateway deployment.

---

## Prerequisites

- Python 3.11 or 3.12
- Docker 24+ and Docker Compose v2 (for Docker deployments)
- Redis 7+ (for rate limiting and session storage)
- A domain with a valid TLS certificate
- Cloudflare account (optional, for Worker deployment)

---

## 1 — Docker Compose (recommended)

### Initial setup

```bash
# Clone the repository
git clone https://github.com/your-org/cyberplatform.git
cd cyberplatform

# Copy and edit environment variables
cp .env.example .env
vim .env   # Fill in all required values

# Start services
docker compose up -d

# Check logs
docker compose logs -f app
```

### Environment file

The minimum required values in `.env`:

```dotenv
APP_ENVIRONMENT=production
SECURITY_API_KEY=cp_<generate-with-scripts/generate_api_key.py>
SECURITY_JWT_SECRET_KEY=<64-char-random-hex>

# At least one integration:
CF_API_TOKEN=<cloudflare-api-token>
```

Generate secrets:

```bash
python scripts/generate_api_key.py --prefix prod
openssl rand -hex 64   # JWT secret
openssl rand -hex 64   # Webhook secrets
```

### Health check

```bash
curl http://localhost:8000/api/v1/health
curl http://localhost:8000/api/v1/health/ready?deep=true
```

### Updating

```bash
git pull
docker compose build app
docker compose up -d --no-deps app
```

---

## 2 — Linux systemd (bare-metal / VM)

### System user and directories

```bash
# Create a dedicated system user (no login shell, no home directory)
sudo useradd --system --no-create-home --shell /usr/sbin/nologin cyberplatform

# Application directory
sudo mkdir -p /opt/cyberplatform
sudo chown cyberplatform:cyberplatform /opt/cyberplatform

# Log directory
sudo mkdir -p /var/log/cyberplatform
sudo chown cyberplatform:cyberplatform /var/log/cyberplatform

# Config directory (secrets here — restrict permissions)
sudo mkdir -p /etc/cyberplatform
sudo chmod 700 /etc/cyberplatform
```

### Python environment

```bash
# As root or via sudo
cd /opt/cyberplatform

# Clone / copy application source
git clone https://github.com/your-org/cyberplatform.git .

# Create virtual environment
python3.12 -m venv venv
venv/bin/pip install --upgrade pip
venv/bin/pip install -e .

sudo chown -R cyberplatform:cyberplatform /opt/cyberplatform
```

### Environment file

```bash
sudo tee /etc/cyberplatform/env > /dev/null <<'EOF'
APP_ENVIRONMENT=production
APP_LOG_LEVEL=info
APP_JSON_LOGS=true
SECURITY_API_KEY=cp_YourKeyHere
SECURITY_JWT_SECRET_KEY=YourJwtSecretHere
CF_API_TOKEN=YourCloudflareTokenHere
# ... add all other required variables
EOF

sudo chmod 600 /etc/cyberplatform/env
sudo chown cyberplatform:cyberplatform /etc/cyberplatform/env
```

### systemd service

```bash
sudo cp deploy/systemd/cyberplatform.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cyberplatform

# Verify
sudo systemctl status cyberplatform
sudo journalctl -u cyberplatform -f
```

### Nginx

```bash
sudo apt install nginx certbot python3-certbot-nginx

# Edit domain name in config first
sudo cp deploy/nginx/nginx.conf /etc/nginx/sites-available/cyberplatform
sudo ln -s /etc/nginx/sites-available/cyberplatform /etc/nginx/sites-enabled/

# Obtain TLS certificate
sudo certbot --nginx -d api.example.com

# Test and reload
sudo nginx -t
sudo systemctl reload nginx
```

### Log rotation

```bash
sudo tee /etc/logrotate.d/cyberplatform > /dev/null <<'EOF'
/var/log/cyberplatform/*.log {
    daily
    rotate 14
    compress
    delaycompress
    missingok
    notifempty
    create 0640 cyberplatform cyberplatform
    postrotate
        systemctl kill --kill-who=main --signal=SIGUSR1 cyberplatform || true
    endscript
}
EOF
```

### Useful commands

```bash
sudo systemctl status cyberplatform       # Service status
sudo systemctl restart cyberplatform      # Full restart
sudo systemctl reload cyberplatform       # Graceful reload (zero downtime)
sudo journalctl -u cyberplatform -f       # Tail logs
sudo journalctl -u cyberplatform --since "1 hour ago"
```

---

## 3 — Cloudflare Workers

The Worker in `workers/cloudflare_worker.js` acts as an edge proxy that:

- Injects webhook signatures before forwarding to the backend.
- Attaches Cloudflare metadata (IP, country, ASN) to headers.
- Filters low bot-score traffic.
- Performs health-check passthrough.

### Prerequisites

```bash
npm install -g wrangler
wrangler login
```

### Configuration

Edit `workers/wrangler.toml`:

1. Replace `REPLACE_WITH_YOUR_CLOUDFLARE_ACCOUNT_ID` with your account ID.
2. Update `routes` with your actual domain patterns.
3. Update `BACKEND_URL` for each environment.

### Secrets (never stored in wrangler.toml)

```bash
# Production webhook secret
wrangler secret put WEBHOOK_SECRET --env production
# Enter the value when prompted

# Staging
wrangler secret put WEBHOOK_SECRET --env staging
```

### Deploy

```bash
# Staging
wrangler deploy --env staging

# Production
wrangler deploy --env production

# Local dev (proxies to localhost:8000)
wrangler dev --env development
```

### Verify

```bash
curl https://api.example.com/health
```

---

## Environment variable reference

See `.env.example` for the full list. Key variables:

| Variable | Required | Description |
|---|---|---|
| `APP_ENVIRONMENT` | Yes | `production \| staging \| development \| test` |
| `SECURITY_API_KEY` | Yes | Platform API key (generate with `scripts/generate_api_key.py`) |
| `SECURITY_JWT_SECRET_KEY` | Yes | JWT signing secret (min 32 chars) |
| `CF_API_TOKEN` | If using CF | Cloudflare API token |
| `CF_WEBHOOK_SECRET` | If using CF webhooks | Shared secret for CF webhook validation |
| `AZURE_TENANT_ID` | If using Graph | Azure tenant ID |
| `AZURE_CLIENT_ID` | If using Graph | App registration client ID |
| `AZURE_CLIENT_SECRET` | If using Graph | App registration client secret |
| `HUNTRESS_API_KEY` | If using Huntress | Huntress API key |
| `HUNTRESS_API_SECRET` | If using Huntress | Huntress API secret |
| `RUNZERO_API_KEY` | If using runZero | runZero export API key |
| `FRESHSERVICE_API_KEY` | If using Freshservice | Freshservice API key |
| `FRESHSERVICE_DOMAIN` | If using Freshservice | `your-org.freshservice.com` |
| `REDIS_URL` | Recommended | `redis://localhost:6379/0` |
| `DATABASE_URL` | Optional | PostgreSQL DSN for persistent audit storage |

---

## Security checklist (production)

- [ ] `SECURITY_API_KEY` is a generated secret, not a predictable value.
- [ ] `SECURITY_JWT_SECRET_KEY` is at least 64 random hex characters.
- [ ] All webhook secrets are unique per vendor.
- [ ] `/etc/cyberplatform/env` is mode 0600, owned by `cyberplatform`.
- [ ] Nginx is the only process listening on port 443.
- [ ] The application listens only on `127.0.0.1:8000` (not `0.0.0.0`).
- [ ] TLS is configured with `TLSv1.2 TLSv1.3` only.
- [ ] HSTS header is present (`max-age=63072000; includeSubDomains; preload`).
- [ ] `/docs`, `/redoc`, and `/openapi.json` return 404 in production (set by `APP_ENVIRONMENT=production`).
- [ ] Log rotation is configured.
- [ ] The `cyberplatform` system user has no login shell and no sudo rights.
- [ ] All integration API tokens use least-privilege scopes.
- [ ] Cloudflare Bot Management is enabled on the zone.
- [ ] Rate limiting is tested and tuned for expected traffic volume.
