"""
app/integrations/microsoft_graph/models.py
==========================================
Pydantic models for Microsoft Graph API response objects.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class GraphModel(BaseModel):
    model_config = ConfigDict(extra="ignore", populate_by_name=True)


class GraphUser(GraphModel):
    """Azure AD user object."""

    id: str
    display_name: str = Field("", alias="displayName")
    user_principal_name: str = Field("", alias="userPrincipalName")
    mail: str | None = None
    account_enabled: bool = Field(True, alias="accountEnabled")
    job_title: str | None = Field(None, alias="jobTitle")
    department: str | None = None
    last_password_change: str | None = Field(None, alias="lastPasswordChangeDateTime")


class GraphDevice(GraphModel):
    """Azure AD registered or joined device."""

    id: str
    display_name: str = Field("", alias="displayName")
    operating_system: str = Field("", alias="operatingSystem")
    os_version: str = Field("", alias="operatingSystemVersion")
    is_compliant: bool | None = Field(None, alias="isCompliant")
    is_managed: bool | None = Field(None, alias="isManaged")
    trust_type: str = Field("", alias="trustType")
    registration_datetime: str | None = Field(None, alias="registrationDateTime")


class GraphSecurityAlert(GraphModel):
    """Microsoft Defender / Sentinel security alert."""

    id: str
    title: str = ""
    description: str = ""
    severity: str = ""
    status: str = ""
    category: str = ""
    created_datetime: str = Field("", alias="createdDateTime")
    last_updated_datetime: str = Field("", alias="lastUpdatedDateTime")
    assigned_to: str | None = Field(None, alias="assignedTo")
    comments: list[dict[str, Any]] = Field(default_factory=list)
    evidence: list[dict[str, Any]] = Field(default_factory=list)


class GraphSignInLog(GraphModel):
    """Azure AD sign-in log entry."""

    id: str
    created_datetime: str = Field("", alias="createdDateTime")
    user_display_name: str = Field("", alias="userDisplayName")
    user_principal_name: str = Field("", alias="userPrincipalName")
    app_display_name: str = Field("", alias="appDisplayName")
    ip_address: str = Field("", alias="ipAddress")
    status: dict[str, Any] = Field(default_factory=dict)
    risk_level_aggregated: str = Field("", alias="riskLevelAggregated")
    risk_state: str = Field("", alias="riskState")
