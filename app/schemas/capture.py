"""Provisional M2 capture HTTP contract (decision D7, pending frontend agreement)."""

from __future__ import annotations

from dataclasses import asdict
from datetime import UTC, datetime
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

from app.domain.capture_contract import (
    CaptureSessionRecord,
    CaptureSource,
    CultivarRecord,
    SampleRecord,
)


class CaptureDto(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CreateCultivarRequest(CaptureDto):
    nsic_code: str
    common_name: str | None = None
    grain_type: str | None = None


class CultivarResponse(CaptureDto):
    cultivar_id: UUID
    nsic_code: str
    common_name: str | None
    grain_type: str | None
    created_at: AwareDatetime


class CultivarPageResponse(CaptureDto):
    items: list[CultivarResponse]
    next_after: str | None


class CreateSampleRequest(CaptureDto):
    sample_id: UUID | None = None
    sample_code: str
    cultivar_id: UUID | None = None
    is_pilot: bool
    provenance_note: str | None = Field(default=None, max_length=2000)

    @model_validator(mode="after")
    def require_cultivar_for_research(self) -> CreateSampleRequest:
        if not self.is_pilot and self.cultivar_id is None:
            raise ValueError("A non-pilot sample requires cultivar_id.")
        return self


class SampleResponse(CaptureDto):
    sample_id: UUID
    sample_code: str
    cultivar_id: UUID | None
    is_pilot: bool
    provenance_note: str | None
    created_by_user_id: UUID
    created_at: AwareDatetime
    archived_at: AwareDatetime | None


class SamplePageResponse(CaptureDto):
    items: list[SampleResponse]
    next_after: str | None


class CreateSessionRequest(CaptureDto):
    session_id: UUID | None = None
    sample_id: UUID
    capture_source: CaptureSource
    device_id: UUID | None = Field(default=None, validate_default=True)
    started_at: AwareDatetime
    notes: str | None = Field(default=None, max_length=2000)
    cultivar_id: UUID | None = None

    @field_validator("device_id")
    @classmethod
    def require_capture_device(cls, value: UUID | None, info) -> UUID | None:
        if value is None and info.data.get("capture_source") != "dataset_replay":
            raise ValueError("A capture device is required for this source.")
        return value

    @field_validator("started_at")
    @classmethod
    def normalize_started_at(cls, value: datetime) -> datetime:
        return value.astimezone(UTC)


class SessionResponse(CaptureDto):
    session_id: UUID
    sample_id: UUID
    device_id: UUID | None
    capture_source: CaptureSource
    started_at: AwareDatetime
    notes: str | None
    created_by_user_id: UUID | None
    created_by_device_id: UUID | None
    created_at: AwareDatetime


def cultivar_response(record: CultivarRecord) -> CultivarResponse:
    values = asdict(record)
    values["cultivar_id"] = values.pop("id")
    return CultivarResponse(**values)


def sample_response(record: SampleRecord) -> SampleResponse:
    values = asdict(record)
    values["sample_id"] = values.pop("id")
    return SampleResponse(**values)


def session_response(record: CaptureSessionRecord) -> SessionResponse:
    values = asdict(record)
    values["session_id"] = values.pop("id")
    values.pop("operator_user_id")
    return SessionResponse(**values)
