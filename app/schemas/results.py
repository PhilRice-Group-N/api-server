"""Provisional run read projections."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class RunEnqueueRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    idempotency_key: str = Field(min_length=1, max_length=200)
    image_pair_id: UUID
    model_artifact_id: UUID
    quantification_paradigm: Literal["paradigm_1_end_to_end", "paradigm_2_modular_nir"]
    runtime_config: dict[str, Any]
    calibration_profile_id: UUID | None = None


class RunEnqueueResponse(BaseModel):
    job_id: UUID
    run_id: UUID
    status: str


class RunStatus(BaseModel):
    run_id: UUID
    job_id: UUID | None
    origin: Literal["server_worker", "edge_import"] = "server_worker"
    inference_location: str | None = None
    image_pair_id: UUID
    status: str
    created_at: datetime
    finished_at: datetime | None
    sealed: bool
    failure_code: str | None


class RunsPage(BaseModel):
    items: list[RunStatus]
    next_after: str | None


class KernelsPage(BaseModel):
    items: list[dict[str, Any]]
    next_after: int | None


class EdgeRunResult(BaseModel):
    manifest: dict[str, Any]
    config_sha256: str
    artifact_sha256: str
    kernels: KernelsPage


class EdgeRunResponse(RunStatus):
    inference_location: str
    result: EdgeRunResult | None


class RunManifest(BaseModel):
    run_id: UUID
    manifest: dict[str, Any]
    inference_location: str
    config_sha256: str
    artifact_sha256: str
    assets: dict[str, str]


class ExportFormat(BaseModel):
    format: Literal["json", "csv"]


class RunSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: UUID
    sample_id: UUID
    session_id: UUID
    image_pair_id: UUID
    model_arm: str
    quantification_paradigm: str
    created_at: datetime
    detected_count: int
    eligible_kernel_count: int
    eligible_valid_kernel_count: int
    excluded_kernel_count: int
    invalid_kernel_count: int
    unmatched_kernel_count: int
    chalky_kernel_count: int | None
    count_chalky_pct: float | None
    mean_r_chalk: float | None
    area_weighted_chalky_pct: float | None
    comparable_scale_verified: bool
    official_gravimetric_chalky_pct: float | None


class SampleSummaryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sample_id: UUID
    latest_run_summary: RunSummary | None
    items: list[RunSummary]
    next_after: str | None
