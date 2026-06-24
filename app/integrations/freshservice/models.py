"""
app/integrations/freshservice/models.py
=========================================
Pydantic models for Freshservice API response objects.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class FreshserviceModel(BaseModel):
    model_config = ConfigDict(extra="ignore", populate_by_name=True)


# Freshservice ticket priority: 1=Low, 2=Medium, 3=High, 4=Urgent
TicketPriority = Literal[1, 2, 3, 4]
# Freshservice ticket status: 2=Open, 3=Pending, 4=Resolved, 5=Closed
TicketStatus = Literal[2, 3, 4, 5]
# Ticket type: Incident, Service Request, Change, Problem
TicketType = Literal["Incident", "Service Request", "Change", "Problem"]


class FreshserviceTicketCreate(FreshserviceModel):
    """Payload for creating a Freshservice ticket."""

    subject: str = Field(description="Ticket subject line")
    description: str = Field(description="HTML or plain text description")
    email: str = Field(description="Requester email address")
    priority: TicketPriority = Field(default=2, description="1=Low, 2=Med, 3=High, 4=Urgent")
    status: TicketStatus = Field(default=2, description="2=Open")
    type: TicketType = Field(default="Incident")
    tags: list[str] = Field(default_factory=list)
    custom_fields: dict[str, Any] = Field(default_factory=dict, alias="custom_fields")
    department_id: int | None = None
    category: str | None = None
    sub_category: str | None = None


class FreshserviceTicket(FreshserviceModel):
    """A Freshservice ITSM ticket."""

    id: int
    subject: str = ""
    description: str = ""
    description_text: str = Field("", alias="description_text")
    status: int = 2
    priority: int = 2
    requester_id: int = 0
    email: str = ""
    type: str = "Incident"
    tags: list[str] = Field(default_factory=list)
    created_at: str = Field("", alias="created_at")
    updated_at: str = Field("", alias="updated_at")
    category: str | None = None
    sub_category: str | None = Field(None, alias="sub_category")
    custom_fields: dict[str, Any] = Field(default_factory=dict)

    @property
    def status_label(self) -> str:
        return {2: "Open", 3: "Pending", 4: "Resolved", 5: "Closed"}.get(self.status, "Unknown")

    @property
    def priority_label(self) -> str:
        return {1: "Low", 2: "Medium", 3: "High", 4: "Urgent"}.get(self.priority, "Unknown")


class FreshserviceAsset(FreshserviceModel):
    """A Freshservice CMDB configuration item / asset."""

    id: int
    name: str = ""
    description: str = ""
    asset_type_id: int = Field(0, alias="asset_type_id")
    asset_tag: str = Field("", alias="asset_tag")
    created_at: str = Field("", alias="created_at")
    updated_at: str = Field("", alias="updated_at")
