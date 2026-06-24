"""
app/schemas/common.py
=====================
Shared Pydantic schemas for API request/response bodies.

These are the *external* contracts (what clients send and receive).
Domain models live in ``app/models/``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Generic, TypeVar
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

T = TypeVar("T")


class APIBaseModel(BaseModel):
    """Base class for all API schemas — permissive input, strict output."""

    model_config = ConfigDict(
        extra="ignore",        # silently drop unknown input fields
        use_enum_values=True,
        populate_by_name=True,
    )


class SuccessResponse(APIBaseModel, Generic[T]):
    """Standard success envelope for single-resource responses."""

    success: bool = True
    data: T
    message: str = ""


class PaginatedResponse(APIBaseModel, Generic[T]):
    """Standard envelope for paginated list responses."""

    success: bool = True
    data: list[T]
    total: int
    page: int
    page_size: int
    has_more: bool


class ErrorDetail(APIBaseModel):
    """Individual error detail entry."""

    field: str | None = None
    message: str


class ErrorResponse(APIBaseModel):
    """Standard error envelope."""

    success: bool = False
    error: str = Field(description="Machine-readable error code")
    message: str = Field(description="Human-readable error description")
    details: list[ErrorDetail] | dict[str, Any] = Field(default_factory=dict)
    request_id: str | None = None


class HealthResponse(APIBaseModel):
    """Health check response schema."""

    status: str
    version: str
    environment: str
    timestamp: datetime
    integrations: dict[str, str] = Field(default_factory=dict)


class PaginationParams(APIBaseModel):
    """Common pagination query parameters."""

    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=25, ge=1, le=100)

    @property
    def offset(self) -> int:
        return (self.page - 1) * self.page_size
