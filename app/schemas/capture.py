"""Provisional M2 capture HTTP contract (decision D7, pending frontend agreement)."""

from __future__ import annotations

import json
import re
from dataclasses import asdict
from datetime import UTC, datetime
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

from app.domain.capture_contract import (
    CaptureSessionRecord,
    CaptureSource,
    CultivarRecord,
    ImagePairRecord,
    IngestedVia,
    PairingMethod,
    QcStatus,
    SampleRecord,
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_MAX_TELEMETRY_BYTES = 16 * 1024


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
    created_by_display_name: str | None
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
    created_by_display_name: str | None
    created_by_device_id: UUID | None
    created_at: AwareDatetime


class SessionPageResponse(CaptureDto):
    items: list[SessionResponse]
    next_after: str | None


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


class PairMetadataIn(CaptureDto):
    model_config = ConfigDict(extra="forbid", strict=True)

    frame_index: int = Field(ge=0)
    captured_at: AwareDatetime | None = Field(default=None, strict=False)
    pairing_method: PairingMethod
    camera_telemetry: dict[str, object] | None = None
    rgb_sha256: str | None = None
    nir_sha256: str | None = None
    source_manifest_sha256: str | None = None

    @field_validator("captured_at")
    @classmethod
    def normalize_captured_at(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return value.astimezone(UTC)

    @field_validator("rgb_sha256", "nir_sha256", "source_manifest_sha256")
    @classmethod
    def validate_hex64(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not _HEX64_RE.fullmatch(value):
            raise ValueError("Digest must be 64 lowercase hexadecimal characters.")
        return value

    @field_validator("camera_telemetry")
    @classmethod
    def validate_telemetry_size(cls, value: dict[str, object] | None) -> dict[str, object] | None:
        if value is None:
            return None
        encoded = json.dumps(value, separators=(",", ":"), allow_nan=False).encode("utf-8")
        if len(encoded) > _MAX_TELEMETRY_BYTES:
            raise ValueError("Serialized camera_telemetry must not exceed 16 KiB.")
        return value


class ImagePairResponse(CaptureDto):
    image_pair_id: UUID
    session_id: UUID
    frame_index: int
    rgb_sha256: str
    nir_sha256: str | None
    width_px: int
    height_px: int
    pairing_method: PairingMethod
    captured_at: AwareDatetime | None
    source_manifest_sha256: str | None
    qc_status: QcStatus
    qc_report: dict[str, object] | None
    ingested_via: IngestedVia
    created_at: AwareDatetime


class ImagePairPageResponse(CaptureDto):
    items: list[ImagePairResponse]
    next_after: str | None


def image_pair_response(record: ImagePairRecord) -> ImagePairResponse:
    return ImagePairResponse(
        image_pair_id=record.id,
        session_id=record.session_id,
        frame_index=record.frame_index,
        rgb_sha256=record.rgb_sha256,
        nir_sha256=record.nir_sha256,
        width_px=record.width_px,
        height_px=record.height_px,
        pairing_method=record.pairing_method,
        captured_at=record.captured_at,
        source_manifest_sha256=record.source_manifest_sha256,
        qc_status=record.qc_status,
        qc_report=record.qc_report_json,
        ingested_via=record.ingested_via,
        created_at=record.created_at,
    )
