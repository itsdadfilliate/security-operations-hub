"""
app/integrations/huntress/models.py
=====================================
Pydantic models for Huntress API response objects.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class HuntressModel(BaseModel):
    model_config = ConfigDict(extra="ignore", populate_by_name=True)


class HuntressOrganization(HuntressModel):
    """A Huntress-managed customer organization."""

    id: int
    account_key: str = Field("", alias="account_key")
    name: str = ""
    created_at: str = Field("", alias="created_at")


class HuntressAgent(HuntressModel):
    """A Huntress agent installed on an endpoint."""

    id: int
    hostname: str = ""
    domain: str = ""
    platform: str = ""
    os: str = ""
    os_version: str = Field("", alias="os_version")
    last_checkin: str | None = Field(None, alias="last_checkin")
    version: str = ""
    organization_key: str = Field("", alias="organization_key")
    isolated: bool = False


class HuntressIncidentReport(HuntressModel):
    """A report associated with a Huntress incident."""

    id: int
    subject: str = ""
    severity: str = ""
    created_at: str = Field("", alias="created_at")


class HuntressIncident(HuntressModel):
    """A Huntress security incident."""

    id: int
    status: str = ""
    sent_to_remediation: bool = Field(False, alias="sent_to_remediation")
    created_at: str = Field("", alias="created_at")
    updated_at: str = Field("", alias="updated_at")
    reports: list[HuntressIncidentReport] = Field(default_factory=list)
    agent_id: int | None = Field(None, alias="agent_id")
