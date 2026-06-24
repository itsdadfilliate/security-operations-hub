"""
app/integrations/cloudflare/models.py
======================================
Pydantic models representing Cloudflare API response objects.

These are *integration models* (internal representations of upstream data).
They differ from API schemas (what the platform exposes to its own clients).
"""

from __future__ import annotations

from typing import Any, Generic, TypeVar

from pydantic import BaseModel, ConfigDict, Field

T = TypeVar("T")


class CloudflareModel(BaseModel):
    """Base model for all Cloudflare response objects."""

    model_config = ConfigDict(extra="ignore", populate_by_name=True)


class CloudflareZone(CloudflareModel):
    """Cloudflare DNS zone."""

    id: str
    name: str
    status: str
    plan: dict[str, Any] = Field(default_factory=dict)
    name_servers: list[str] = Field(default_factory=list)
    original_name_servers: list[str] = Field(default_factory=list)

    @property
    def plan_name(self) -> str:
        return self.plan.get("name", "free")


class CloudflareDNSRecord(CloudflareModel):
    """A single DNS record within a Cloudflare zone."""

    id: str
    zone_id: str = ""
    zone_name: str = ""
    name: str
    type: str
    content: str
    ttl: int = 1
    proxied: bool = False
    proxiable: bool = False
    comment: str = ""
    tags: list[str] = Field(default_factory=list)
    created_on: str = ""
    modified_on: str = ""


class CloudflareFirewallRule(CloudflareModel):
    """A Cloudflare WAF firewall rule."""

    id: str = ""
    description: str = ""
    action: str = ""
    priority: int = 1
    paused: bool = False
    filter: dict[str, Any] = Field(default_factory=dict)

    @property
    def expression(self) -> str:
        return self.filter.get("expression", "")

    @property
    def enabled(self) -> bool:
        return not self.paused


class CloudflareWorkerScript(CloudflareModel):
    """A Cloudflare Workers script record."""

    id: str = ""
    etag: str = ""
    handlers: list[str] = Field(default_factory=list)
    modified_on: str = ""
    created_on: str = ""
    usage_model: str = "bundled"


class CloudflareResponse(CloudflareModel, Generic[T]):
    """
    Standard Cloudflare API response envelope.

    ``{ "result": <T>, "success": true, "errors": [], "messages": [] }``
    """

    result: T | None = None
    success: bool = True
    errors: list[dict[str, Any]] = Field(default_factory=list)
    messages: list[dict[str, Any]] = Field(default_factory=list)


class CloudflareListResponse(CloudflareModel, Generic[T]):
    """Cloudflare paginated list response."""

    result: list[T] = Field(default_factory=list)
    success: bool = True
    errors: list[dict[str, Any]] = Field(default_factory=list)
    result_info: dict[str, Any] = Field(default_factory=dict)
