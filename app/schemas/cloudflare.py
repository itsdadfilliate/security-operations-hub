"""
app/schemas/cloudflare.py
=========================
API schemas for Cloudflare integration endpoints.
"""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from app.schemas.common import APIBaseModel


class DNSRecordCreateRequest(APIBaseModel):
    """Request body for creating a DNS record via the platform API."""

    name: str = Field(description="DNS record name (e.g. 'subdomain.example.com')")
    record_type: Literal["A", "AAAA", "CNAME", "MX", "TXT", "SRV", "NS"] = Field(
        alias="type", description="DNS record type"
    )
    content: str = Field(description="DNS record value")
    ttl: int = Field(default=1, ge=1, description="TTL in seconds; 1 = automatic")
    proxied: bool = Field(default=False, description="Whether to proxy through Cloudflare")
    comment: str = Field(default="", description="Optional comment for the record")


class DNSRecordResponse(APIBaseModel):
    """DNS record as returned by Cloudflare."""

    id: str
    name: str
    type: str
    content: str
    ttl: int
    proxied: bool
    comment: str = ""
    created_on: str = ""
    modified_on: str = ""


class FirewallRuleCreateRequest(APIBaseModel):
    """Request body for creating a Cloudflare firewall rule."""

    description: str = Field(description="Human-readable description of the rule")
    expression: str = Field(
        description="Cloudflare Firewall Rules expression (e.g. 'ip.src eq 1.2.3.4')"
    )
    action: Literal["block", "challenge", "js_challenge", "managed_challenge", "allow", "log"] = (
        Field(description="Action to take when the rule matches")
    )
    priority: int = Field(default=1, ge=1, le=2147483647)
    enabled: bool = Field(default=True)


class FirewallRuleResponse(APIBaseModel):
    """Firewall rule response."""

    id: str
    description: str
    expression: str
    action: str
    priority: int
    enabled: bool


class ZoneResponse(APIBaseModel):
    """Cloudflare zone summary."""

    id: str
    name: str
    status: str
    plan: str = ""
    name_servers: list[str] = Field(default_factory=list)


class WorkerDeployRequest(APIBaseModel):
    """Request to deploy a Cloudflare Worker script."""

    script_name: str = Field(description="Worker script name (identifier)")
    script_content: str = Field(description="JavaScript source code of the Worker")
    routes: list[str] = Field(
        default_factory=list,
        description="URL patterns to attach this Worker to (e.g. 'example.com/api/*')",
    )


class IPBlockRequest(APIBaseModel):
    """Request to block an IP address via Cloudflare WAF."""

    ip_address: str = Field(description="IPv4 or IPv6 address to block")
    reason: str = Field(default="", description="Reason for the block (stored in rule comment)")
    ttl_minutes: int | None = Field(
        default=None,
        description="If set, the rule will be deleted after this many minutes (placeholder)",
    )
