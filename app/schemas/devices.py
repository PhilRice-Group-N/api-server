"""Public device request and metadata shapes; secrets never appear here."""

from __future__ import annotations

from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field


class DeviceDto(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CreateDeviceRequest(DeviceDto):
    display_name: str = Field(min_length=1, max_length=120)
    hardware_profile: str = Field(min_length=1)
    hal_mode: str = Field(pattern="^(replay|legacy_pi|pi5_conveyor)$")


class DeviceResponse(DeviceDto):
    id: UUID
    display_name: str
    hardware_profile: str
    hal_mode: str
    status: str
    last_seen_at: AwareDatetime | None
    retired_at: AwareDatetime | None


class CredentialMetadata(DeviceDto):
    id: UUID
    device_id: UUID
    created_by_user_id: UUID
    created_at: AwareDatetime
    expires_at: AwareDatetime | None
    revoked_at: AwareDatetime | None


def device_response(row) -> DeviceResponse:
    return DeviceResponse.model_validate({key: row[key] for key in DeviceResponse.model_fields})


def credential_metadata(row) -> CredentialMetadata:
    return CredentialMetadata.model_validate(
        {key: row[key] for key in CredentialMetadata.model_fields}
    )
