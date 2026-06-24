"""
app/config.py
=============
Centralized, environment-driven configuration using pydantic-settings.

All settings are read from environment variables (or .env file).
No secrets are hardcoded here. Every field documents its purpose and
the expected env var name.

Usage:
    from app.config import settings
    print(settings.app_name)
"""

from __future__ import annotations

import os
from functools import lru_cache
from typing import Literal

from pydantic import AnyHttpUrl, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class AppSettings(BaseSettings):
    """Core application settings."""

    app_name: str = Field(default="CyberPlatform", description="Human-readable application name")
    app_env: Literal["development", "staging", "production"] = Field(
        default="production", description="Deployment environment"
    )
    app_debug: bool = Field(default=False, description="Enable debug mode (never in production)")
    app_host: str = Field(default="0.0.0.0", description="Bind host")
    app_port: int = Field(default=8000, description="Bind port")
    app_workers: int = Field(default=4, description="Gunicorn worker count")
    app_log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = Field(
        default="INFO"
    )
    app_root_path: str = Field(default="", description="ASGI root path if behind a sub-path proxy")
    app_allowed_hosts: str = Field(default="*", description="Comma-separated allowed hostnames")
    app_cors_origins: str = Field(default="", description="Comma-separated CORS allowed origins")

    @property
    def allowed_hosts_list(self) -> list[str]:
        return [h.strip() for h in self.app_allowed_hosts.split(",") if h.strip()]

    @property
    def cors_origins_list(self) -> list[str]:
        return [o.strip() for o in self.app_cors_origins.split(",") if o.strip()]


class SecuritySettings(BaseSettings):
    """Security and authentication settings."""

    secret_key: str = Field(
        ...,
        min_length=32,
        description="Application secret key — must be at least 32 characters",
    )
    api_key_header: str = Field(default="X-API-Key", description="HTTP header name for API keys")
    api_keys: str = Field(
        default="",
        description="Comma-separated list of valid API keys",
    )
    jwt_algorithm: str = Field(default="HS256")
    jwt_access_token_expire_minutes: int = Field(default=60)
    jwt_refresh_token_expire_days: int = Field(default=7)

    @property
    def valid_api_keys(self) -> set[str]:
        return {k.strip() for k in self.api_keys.split(",") if k.strip()}


class RateLimitSettings(BaseSettings):
    """Rate limiting configuration."""

    rate_limit_enabled: bool = Field(default=True)
    rate_limit_default: str = Field(default="100/minute")
    rate_limit_webhook: str = Field(default="200/minute")
    rate_limit_storage: str = Field(default="memory://")


class CloudflareSettings(BaseSettings):
    """Cloudflare API integration settings."""

    cf_api_token: str = Field(default="", description="Cloudflare API token")
    cf_account_id: str = Field(default="", description="Cloudflare account ID")
    cf_zone_id: str = Field(default="", description="Cloudflare zone ID")
    cf_base_url: AnyHttpUrl = Field(
        default="https://api.cloudflare.com/client/v4",  # type: ignore[assignment]
        description="Cloudflare API base URL",
    )
    cf_workers_subdomain: str = Field(default="", description="Cloudflare Workers subdomain")
    cf_webhook_secret: str = Field(
        default="", description="HMAC secret for Cloudflare webhook verification"
    )

    @property
    def is_configured(self) -> bool:
        return bool(self.cf_api_token and self.cf_account_id)


class MicrosoftGraphSettings(BaseSettings):
    """Microsoft Graph / Azure AD settings."""

    azure_tenant_id: str = Field(default="")
    azure_client_id: str = Field(default="")
    azure_client_secret: str = Field(default="")
    azure_authority: str = Field(
        default="https://login.microsoftonline.com/{tenant_id}"
    )
    graph_base_url: AnyHttpUrl = Field(
        default="https://graph.microsoft.com/v1.0"  # type: ignore[assignment]
    )
    graph_scopes: str = Field(default="https://graph.microsoft.com/.default")

    @property
    def authority_url(self) -> str:
        return self.azure_authority.replace("{tenant_id}", self.azure_tenant_id)

    @property
    def is_configured(self) -> bool:
        return bool(self.azure_tenant_id and self.azure_client_id and self.azure_client_secret)


class HuntressSettings(BaseSettings):
    """Huntress integration settings."""

    huntress_api_key: str = Field(default="")
    huntress_api_secret: str = Field(default="")
    huntress_base_url: AnyHttpUrl = Field(
        default="https://api.huntress.io/v1"  # type: ignore[assignment]
    )
    huntress_webhook_secret: str = Field(default="")

    @property
    def is_configured(self) -> bool:
        return bool(self.huntress_api_key and self.huntress_api_secret)


class RunZeroSettings(BaseSettings):
    """runZero integration settings."""

    runzero_api_token: str = Field(default="")
    runzero_base_url: AnyHttpUrl = Field(
        default="https://console.runzero.com/api/v1.0"  # type: ignore[assignment]
    )
    runzero_org_id: str = Field(default="")
    runzero_webhook_secret: str = Field(default="")

    @property
    def is_configured(self) -> bool:
        return bool(self.runzero_api_token)


class FreshserviceSettings(BaseSettings):
    """Freshservice integration settings."""

    freshservice_api_key: str = Field(default="")
    freshservice_domain: str = Field(default="")
    freshservice_base_url: str = Field(default="")
    freshservice_webhook_secret: str = Field(default="")

    @property
    def is_configured(self) -> bool:
        return bool(self.freshservice_api_key and self.freshservice_domain)

    @property
    def effective_base_url(self) -> str:
        if self.freshservice_base_url:
            return self.freshservice_base_url
        if self.freshservice_domain:
            return f"https://{self.freshservice_domain}/api/v2"
        return ""


class SIEMSettings(BaseSettings):
    """SIEM integration settings (generic / Splunk HEC by default)."""

    siem_enabled: bool = Field(default=False)
    siem_type: str = Field(default="splunk")
    siem_hec_url: str = Field(default="")
    siem_hec_token: str = Field(default="")
    siem_index: str = Field(default="cyberplatform")


class DatabaseSettings(BaseSettings):
    """Database settings (optional — for persistent audit storage)."""

    database_url: str = Field(
        default="sqlite+aiosqlite:///./cyberplatform.db",
        description="Async database URL",
    )


class RedisSettings(BaseSettings):
    """Redis settings (optional — for rate limiting and caching)."""

    redis_url: str = Field(default="redis://localhost:6379/0")


class AuditSettings(BaseSettings):
    """Audit logging settings."""

    audit_log_enabled: bool = Field(default=True)
    audit_log_file: str = Field(
        default="", description="Absolute path to audit JSONL file; blank = stdout only"
    )
    audit_log_to_siem: bool = Field(default=False)


class HttpClientSettings(BaseSettings):
    """Outbound HTTP client settings."""

    http_timeout_seconds: int = Field(default=30)
    http_max_retries: int = Field(default=3)
    http_retry_backoff_factor: float = Field(default=0.5)
    http_pool_max_connections: int = Field(default=20)
    http_pool_max_keepalive: int = Field(default=10)


class Settings(
    AppSettings,
    SecuritySettings,
    RateLimitSettings,
    CloudflareSettings,
    MicrosoftGraphSettings,
    HuntressSettings,
    RunZeroSettings,
    FreshserviceSettings,
    SIEMSettings,
    DatabaseSettings,
    RedisSettings,
    AuditSettings,
    HttpClientSettings,
):
    """
    Aggregated application settings.

    Reads from environment variables and optionally a .env file.
    Pydantic-settings will coerce types and validate values at startup;
    a missing required field (e.g. SECRET_KEY) causes an immediate, clear error.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        # Extra fields are silently ignored to allow forward compatibility
        extra="ignore",
    )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """
    Return a cached singleton Settings instance.

    Using lru_cache ensures the .env file is read exactly once at startup.
    In tests, call get_settings.cache_clear() before patching env vars.
    """
    return Settings()


# Module-level alias for convenient imports
settings: Settings = get_settings()
