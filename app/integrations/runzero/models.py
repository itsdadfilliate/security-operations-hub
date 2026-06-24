"""
app/integrations/runzero/models.py
====================================
Pydantic models for runZero API response objects.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class RunZeroModel(BaseModel):
    model_config = ConfigDict(extra="ignore", populate_by_name=True)


class RunZeroAsset(RunZeroModel):
    """A network asset discovered by runZero."""

    id: str
    addresses: list[str] = Field(default_factory=list)
    names: list[str] = Field(default_factory=list)
    os: str = ""
    hw: str = ""
    type: str = ""
    first_seen: int = 0
    last_seen: int = 0
    services: dict[str, Any] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)
    attributes: dict[str, Any] = Field(default_factory=dict)

    @property
    def primary_address(self) -> str:
        return self.addresses[0] if self.addresses else ""

    @property
    def primary_name(self) -> str:
        return self.names[0] if self.names else ""


class RunZeroSite(RunZeroModel):
    """A runZero scan site."""

    id: str
    name: str = ""
    description: str = ""
    scope: str = ""
    created_at: int = 0


class RunZeroScan(RunZeroModel):
    """A runZero scan task."""

    id: str
    name: str = ""
    site_id: str = Field("", alias="site_id")
    status: str = ""
    targets: str = ""
    rate: int = 0
    created_at: int = 0
    completed_at: int | None = None
