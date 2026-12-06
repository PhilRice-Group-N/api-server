"""Current human identity response."""

from uuid import UUID

from pydantic import BaseModel, ConfigDict


class AuthMeResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    display_name: str
    role: str
    is_active: bool
