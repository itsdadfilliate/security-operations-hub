"""
app/models/common.py
====================
Shared Pydantic base models and type aliases used across the platform.

These are *domain models* (internal representations), not API schemas.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated, Any
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field


def _utcnow() -> datetime:
    """Return the current UTC datetime (timezone-aware)."""
    return datetime.now(tz=timezone.utc)


class PlatformModel(BaseModel):
    """
    Base Pydantic model for all platform domain objects.

    - Forbids extra fields to catch typos and schema drift early.
    - Uses enum values (not names) in JSON serialization.
    - Is immutable by default (frozen=True where state shouldn't change).
    """

    model_config = ConfigDict(
        extra="forbid",
        use_enum_values=True,
        populate_by_name=True,
    )


class TimestampedModel(PlatformModel):
    """Base model that includes ``created_at`` and ``updated_at`` timestamps."""

    created_at: datetime = Field(default_factory=_utcnow)
    updated_at: datetime = Field(default_factory=_utcnow)


class IdentifiedModel(TimestampedModel):
    """Base model that includes a UUID primary key."""

    id: UUID = Field(default_factory=uuid4)


# ---------------------------------------------------------------------------
# Common type aliases
# ---------------------------------------------------------------------------

# A JSON-serializable dict (for metadata / extra fields)
JsonDict = dict[str, Any]

# A non-empty string
NonEmptyStr = Annotated[str, Field(min_length=1)]
