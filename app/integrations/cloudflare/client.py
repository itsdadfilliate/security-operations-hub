"""
app/integrations/cloudflare/client.py
======================================
Cloudflare API client — typed wrappers around the Cloudflare REST API v4.

Documentation: https://developers.cloudflare.com/api/

Authentication: API token (Bearer) — scoped to minimum required permissions.
Never use Global API Key (deprecated, overly permissive).

Permissions required:
- Zone:Read — list zones, read zone settings
- DNS:Edit — manage DNS records
- Firewall Services:Edit — manage WAF/firewall rules
- Workers Scripts:Edit — deploy Worker scripts
"""

from __future__ import annotations

from typing import Any

from app.config import settings
from app.core.exceptions import IntegrationNotConfiguredError
from app.integrations.base import BaseIntegrationClient
from app.integrations.cloudflare.models import (
    CloudflareDNSRecord,
    CloudflareFirewallRule,
    CloudflareListResponse,
    CloudflareResponse,
    CloudflareZone,
)


class CloudflareClient(BaseIntegrationClient):
    """
    Async client for the Cloudflare API v4.

    All methods return typed Pydantic models.  Raw Cloudflare API responses
    are validated and unwrapped from the standard ``{ result, success, errors }``
    envelope before being returned.
    """

    name = "cloudflare"

    def __init__(self) -> None:
        super().__init__()
        if not settings.cf_api_token:
            raise IntegrationNotConfiguredError("cloudflare")
        self.base_url = str(settings.cf_base_url)
        self.account_id = settings.cf_account_id
        self.zone_id = settings.cf_zone_id

    def _build_auth_headers(self) -> dict[str, str]:
        # INSERT REAL CF_API_TOKEN in .env — never hardcode here
        return {
            "Authorization": f"Bearer {settings.cf_api_token}",
            "Content-Type": "application/json",
        }

    async def check_connectivity(self) -> bool:
        """Verify the API token is valid by hitting the /user/tokens/verify endpoint."""
        try:
            response = await self._get("/user/tokens/verify")
            data = response.json()
            return data.get("success", False)
        except Exception:
            return False

    # -------------------------------------------------------------------------
    # Zone operations
    # -------------------------------------------------------------------------

    async def list_zones(self, *, page: int = 1, per_page: int = 20) -> list[CloudflareZone]:
        """
        List all zones accessible to the API token.

        Args:
            page: Page number (1-indexed).
            per_page: Results per page (max 50).

        Returns:
            List of ``CloudflareZone`` objects.
        """
        response = await self._get(
            "/zones",
            params={"page": page, "per_page": per_page},
        )
        data: dict[str, Any] = response.json()
        return [CloudflareZone.model_validate(z) for z in data.get("result", [])]

    async def get_zone(self, zone_id: str | None = None) -> CloudflareZone:
        """
        Retrieve details for a specific zone.

        Args:
            zone_id: Cloudflare zone ID. Defaults to ``CF_ZONE_ID`` from config.

        Returns:
            ``CloudflareZone`` object.
        """
        zid = zone_id or self.zone_id
        response = await self._get(f"/zones/{zid}")
        data: dict[str, Any] = response.json()
        return CloudflareZone.model_validate(data["result"])

    # -------------------------------------------------------------------------
    # DNS record operations
    # -------------------------------------------------------------------------

    async def list_dns_records(
        self,
        zone_id: str | None = None,
        *,
        record_type: str | None = None,
        name: str | None = None,
    ) -> list[CloudflareDNSRecord]:
        """
        List DNS records for a zone.

        Args:
            zone_id: Zone ID (defaults to configured zone).
            record_type: Filter by type (A, CNAME, MX, etc.).
            name: Filter by record name.

        Returns:
            List of ``CloudflareDNSRecord`` objects.
        """
        zid = zone_id or self.zone_id
        params: dict[str, Any] = {}
        if record_type:
            params["type"] = record_type
        if name:
            params["name"] = name

        response = await self._get(f"/zones/{zid}/dns_records", params=params or None)
        data: dict[str, Any] = response.json()
        return [CloudflareDNSRecord.model_validate(r) for r in data.get("result", [])]

    async def create_dns_record(
        self,
        record_type: str,
        name: str,
        content: str,
        *,
        zone_id: str | None = None,
        ttl: int = 1,
        proxied: bool = False,
        comment: str = "",
    ) -> CloudflareDNSRecord:
        """
        Create a DNS record in the specified zone.

        Args:
            record_type: DNS record type (A, AAAA, CNAME, MX, TXT, etc.).
            name: Record name (e.g. ``subdomain.example.com``).
            content: Record value.
            zone_id: Zone ID (defaults to configured zone).
            ttl: TTL in seconds; 1 = automatic.
            proxied: Whether to proxy through Cloudflare CDN.
            comment: Optional comment for the record.

        Returns:
            The created ``CloudflareDNSRecord``.
        """
        zid = zone_id or self.zone_id
        payload: dict[str, Any] = {
            "type": record_type,
            "name": name,
            "content": content,
            "ttl": ttl,
            "proxied": proxied,
        }
        if comment:
            payload["comment"] = comment

        response = await self._post(f"/zones/{zid}/dns_records", json=payload)
        data: dict[str, Any] = response.json()
        return CloudflareDNSRecord.model_validate(data["result"])

    async def update_dns_record(
        self,
        record_id: str,
        *,
        zone_id: str | None = None,
        **fields: Any,
    ) -> CloudflareDNSRecord:
        """
        Update an existing DNS record (PATCH — partial update).

        Args:
            record_id: Cloudflare DNS record ID.
            zone_id: Zone ID (defaults to configured zone).
            **fields: Fields to update (type, name, content, ttl, proxied, comment).

        Returns:
            The updated ``CloudflareDNSRecord``.
        """
        zid = zone_id or self.zone_id
        response = await self._patch(f"/zones/{zid}/dns_records/{record_id}", json=fields)
        data: dict[str, Any] = response.json()
        return CloudflareDNSRecord.model_validate(data["result"])

    async def delete_dns_record(
        self,
        record_id: str,
        zone_id: str | None = None,
    ) -> str:
        """
        Delete a DNS record.

        Args:
            record_id: Cloudflare DNS record ID.
            zone_id: Zone ID (defaults to configured zone).

        Returns:
            The deleted record ID.
        """
        zid = zone_id or self.zone_id
        response = await self._delete(f"/zones/{zid}/dns_records/{record_id}")
        data: dict[str, Any] = response.json()
        return data.get("result", {}).get("id", record_id)

    # -------------------------------------------------------------------------
    # Firewall / WAF
    # -------------------------------------------------------------------------

    async def create_firewall_rule(
        self,
        expression: str,
        action: str,
        description: str = "",
        *,
        zone_id: str | None = None,
        priority: int = 1,
        enabled: bool = True,
    ) -> CloudflareFirewallRule:
        """
        Create a Cloudflare WAF custom rule.

        Args:
            expression: Cloudflare Ruleset expression language string.
            action: Rule action (block, challenge, managed_challenge, log, allow).
            description: Human-readable description.
            zone_id: Zone ID.
            priority: Rule evaluation priority.
            enabled: Whether the rule is active.

        Returns:
            The created ``CloudflareFirewallRule``.
        """
        zid = zone_id or self.zone_id
        payload = {
            "filter": {"expression": expression},
            "action": action,
            "description": description,
            "priority": priority,
            "paused": not enabled,
        }
        response = await self._post(f"/zones/{zid}/firewall/rules", json=[payload])
        data: dict[str, Any] = response.json()
        # Cloudflare returns a list even for a single rule creation
        results = data.get("result", [])
        return CloudflareFirewallRule.model_validate(results[0] if results else data)

    async def block_ip(
        self,
        ip_address: str,
        *,
        zone_id: str | None = None,
        reason: str = "",
    ) -> CloudflareFirewallRule:
        """
        Convenience: create a WAF rule that blocks a specific IP.

        Args:
            ip_address: IPv4 or IPv6 address to block.
            zone_id: Zone ID.
            reason: Human-readable reason for the block.

        Returns:
            The created ``CloudflareFirewallRule``.
        """
        expression = f"ip.src eq {ip_address}"
        description = reason or f"Blocked: {ip_address}"
        return await self.create_firewall_rule(
            expression=expression,
            action="block",
            description=description,
            zone_id=zone_id,
        )

    # -------------------------------------------------------------------------
    # Workers
    # -------------------------------------------------------------------------

    async def deploy_worker(
        self,
        script_name: str,
        script_content: str,
    ) -> dict[str, Any]:
        """
        Upload/update a Cloudflare Worker script.

        Args:
            script_name: The script identifier (slug).
            script_content: JavaScript source code.

        Returns:
            Raw Cloudflare API response dict.
        """
        response = await self._put(
            f"/accounts/{self.account_id}/workers/scripts/{script_name}",
            data={"metadata": '{"main_module": "worker.js"}'},
            extra_headers={"Content-Type": "application/javascript"},
        )
        return response.json()


# ---------------------------------------------------------------------------
# Singleton factory
# ---------------------------------------------------------------------------

_cf_client: CloudflareClient | None = None


async def get_cloudflare_client() -> CloudflareClient:
    """
    Return the initialized singleton Cloudflare client.

    Used as a FastAPI dependency: ``Depends(get_cloudflare_client)``.
    """
    global _cf_client
    if _cf_client is None:
        _cf_client = CloudflareClient()
        await _cf_client.initialize()
    return _cf_client
