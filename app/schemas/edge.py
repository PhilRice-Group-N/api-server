"""Provisional device sync requests and receipts."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

from app.domain.capture_contract import PairingMethod

_HEX = re.compile(r"[0-9a-f]{64}\Z")


def _no_float(value: object) -> bool:
    if isinstance(value, float):
        return False
    if isinstance(value, dict):
        return all(isinstance(k, str) and _no_float(v) for k, v in value.items())
    if isinstance(value, list):
        return all(_no_float(v) for v in value)
    return value is None or isinstance(value, (str, int, bool))


class EdgePayload(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    session_id: UUID = Field(strict=False)
    sample_id: UUID = Field(strict=False)
    device_id: UUID = Field(strict=False)
    capture_source: Literal["dataset_replay", "legacy_rpi_noir", "pi5_conveyor_v2"]
    session_started_at: AwareDatetime = Field(strict=False)
    image_pair_id: UUID = Field(strict=False)
    frame_index: int = Field(ge=0)
    captured_at: AwareDatetime | None = Field(strict=False)
    pairing_method: PairingMethod
    camera_telemetry: dict[str, object] | None
    rgb_sha256: str
    nir_sha256: str | None

    @field_validator("camera_telemetry")
    @classmethod
    def telemetry(cls, value: dict[str, object] | None) -> dict[str, object] | None:
        if value is not None and (
            not _no_float(value)
            or len(json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()) > 16384
        ):
            raise ValueError("Telemetry must contain no floats and fit within 16 KiB.")
        return value

    @field_validator("session_started_at", "captured_at")
    @classmethod
    def utc_time(cls, value: datetime | None) -> datetime | None:
        return value.astimezone(UTC) if value is not None else None

    @field_validator("rgb_sha256", "nir_sha256")
    @classmethod
    def digest(cls, value: str | None) -> str | None:
        if value is not None and not _HEX.fullmatch(value):
            raise ValueError("Digest must be 64 lowercase hexadecimal characters.")
        return value


class EdgeRunPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    run_id: UUID = Field(strict=False)
    image_pair_id: UUID = Field(strict=False)
    model_artifact_id: UUID = Field(strict=False)
    model_artifact_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    model_artifact_identity_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    runtime: str
    ai_core_version: str
    config_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    rgb_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    nir_sha256: str | None = Field(pattern=r"^[0-9a-f]{64}$")
    calibration_profile_id: UUID | None = Field(strict=False)
    quantification_paradigm: Literal["paradigm_1_end_to_end", "paradigm_2_modular_nir"]
    manifest: dict[str, Any]
    kernels: list[dict[str, Any]] = Field(max_length=5000)
    predicted_instances: list[dict[str, Any]] = Field(max_length=5000)
    summary: dict[str, Any]


class EdgeSyncRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    event_type: str
    idempotency_key: str = Field(min_length=1, max_length=255)
    payload_sha256: str
    payload: EdgePayload | EdgeRunPayload

    @model_validator(mode="after")
    def match_event(self) -> EdgeSyncRequest:
        if (self.event_type == "analysis_run_upload") != isinstance(self.payload, EdgeRunPayload):
            raise ValueError("Event type and payload disagree")
        return self

    @field_validator("payload_sha256")
    @classmethod
    def digest(cls, value: str) -> str:
        if not _HEX.fullmatch(value):
            raise ValueError("Digest must be 64 lowercase hexadecimal characters.")
        return value


class SyncReceipt(BaseModel):
    status: Literal["committed", "acknowledged_replay"]
    receipt_id: UUID
    device_id: UUID
    idempotency_key: str
    payload_sha256: str
    event_type: str
    image_pair_id: UUID | None
    run_id: UUID | None = None
    durable_commit_verified: bool = True
    assets_checksum_verified: bool = True


class SyncConflictItem(BaseModel):
    id: UUID
    device_id: UUID
    idempotency_key: str
    expected_payload_sha256: str
    received_payload_sha256: str
    received_at: AwareDatetime
    resolution: str


class SyncConflictPage(BaseModel):
    items: list[SyncConflictItem]
    next_after: str | None
