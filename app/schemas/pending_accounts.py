"""PendingAccount DTOs from 022 §11.3 and §11.10 (proposed, not frozen)."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, field_serializer


class PendingAccountResponse(BaseModel):
    auth_user_id: UUID
    email: str
    provider: str
    created_at: datetime

    @field_serializer("created_at")
    def serialize_utc(self, value: datetime) -> str:
        return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


class PendingAccountPageResponse(BaseModel):
    items: list[PendingAccountResponse]
    next_after: str | None
