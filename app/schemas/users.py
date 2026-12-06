"""Frozen Package L request and response DTOs."""

from __future__ import annotations

import re
from datetime import datetime
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_serializer,
    field_validator,
    model_validator,
)

from app.domain.identity_contract import Role

_EMAIL = re.compile(r"^[^@\s]+@[^@\s.]+(?:\.[^@\s.]+)+$")


class LinkUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    auth_user_id: UUID
    expected_email: str = Field(min_length=3, max_length=254)
    display_name: str = Field(min_length=1, max_length=120)
    role: Role

    @field_validator("expected_email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        if not _EMAIL.fullmatch(value):
            raise ValueError("Enter a valid email address.")
        return value


class UpdateUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    expected_version: int = Field(ge=1)
    display_name: str | None = Field(default=None, min_length=1, max_length=120)
    role: Role | None = None
    is_active: bool | None = None

    @model_validator(mode="after")
    def require_change(self) -> UpdateUserRequest:
        if self.display_name is None and self.role is None and self.is_active is None:
            raise ValueError("At least one user field must be provided.")
        return self


class UserResponse(BaseModel):
    id: UUID
    display_name: str
    role: Role
    is_active: bool
    created_at: datetime
    updated_at: datetime
    created_by_user_id: UUID | None
    deactivated_at: datetime | None
    version: int

    @field_serializer("created_at", "updated_at", "deactivated_at")
    def serialize_utc(self, value: datetime | None) -> str | None:
        return value.isoformat().replace("+00:00", "Z") if value is not None else None


class UserPageResponse(BaseModel):
    items: list[UserResponse]
    next_after: str | None


class UserCreatedResponse(BaseModel):
    user: UserResponse
    operation_id: UUID | None = None


def user_response(record) -> UserResponse:
    return UserResponse(
        id=record.id,
        display_name=record.display_name,
        role=record.role,
        is_active=record.is_active,
        created_at=record.created_at,
        updated_at=record.updated_at,
        created_by_user_id=record.created_by_user_id,
        deactivated_at=record.deactivated_at,
        version=record.version,
    )
