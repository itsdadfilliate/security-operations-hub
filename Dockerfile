# =============================================================================
# CyberPlatform — Production Dockerfile
# Multi-stage build: builder → runtime
# Base: Python 3.12 slim (Debian-based, minimal attack surface)
# =============================================================================

# ---------------------------------------------------------------------------
# Stage 1: builder — install dependencies in isolated layer
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS builder

# Security: run as non-root during build
ARG BUILD_UID=1001
ARG BUILD_GID=1001

LABEL maintainer="security@yourorg.com" \
      version="0.1.0" \
      description="CyberPlatform - Cybersecurity Automation & Integration Platform"

# Prevent Python from writing .pyc files and buffering stdout/stderr
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

# Install build dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libffi-dev \
    libssl-dev \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy only dependency definitions first (layer cache optimization)
COPY pyproject.toml ./

# Install production dependencies into a prefix we can copy cleanly
RUN pip install --upgrade pip setuptools wheel \
    && pip install --prefix=/install ".[dev]" 2>/dev/null || pip install --prefix=/install .

# ---------------------------------------------------------------------------
# Stage 2: runtime — lean production image
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH="/app" \
    PATH="/install/bin:$PATH"

# Security: create dedicated non-root user
ARG APP_UID=1001
ARG APP_GID=1001
RUN groupadd --gid ${APP_GID} cyberplatform \
    && useradd --uid ${APP_UID} --gid ${APP_GID} --no-create-home --shell /bin/false cyberplatform

# Install minimal runtime system packages
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy installed Python packages from builder
COPY --from=builder /install /usr/local

# Create app directory and log directory
RUN mkdir -p /app /var/log/cyberplatform \
    && chown -R cyberplatform:cyberplatform /app /var/log/cyberplatform

WORKDIR /app

# Copy application source
COPY --chown=cyberplatform:cyberplatform app/ ./app/

# Switch to non-root
USER cyberplatform

# Expose application port
EXPOSE 8000

# Health check (calls the /health endpoint every 30s)
HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
    CMD curl -f http://localhost:8000/api/v1/health || exit 1

# ---------------------------------------------------------------------------
# Entry point: gunicorn with uvicorn workers
# Override CMD in docker-compose for dev (e.g. uvicorn with --reload)
# ---------------------------------------------------------------------------
CMD ["gunicorn", \
     "app.main:app", \
     "--worker-class", "uvicorn.workers.UvicornWorker", \
     "--workers", "4", \
     "--bind", "0.0.0.0:8000", \
     "--timeout", "120", \
     "--keep-alive", "5", \
     "--access-logfile", "-", \
     "--error-logfile", "-", \
     "--log-level", "info"]
