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


class RunCultivar(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cultivar_id: UUID
    nsic_code: str
    common_name: str | None = None
    grain_type: str | None = None


class RunStatus(BaseModel):
    run_id: UUID
    job_id: UUID | None
    origin: Literal["server_worker", "edge_import"] = "server_worker"
    inference_location: str | None = None
    image_pair_id: UUID
    sample_id: UUID | None = None
    session_id: UUID | None = None
    cultivar: RunCultivar | None = None
    model_arm: str | None = None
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
    """Core-computed chalkiness summary of ONE sealed run (not a whole-sample aggregate).

    Percentages are on a 0-100 scale; ``mean_r_chalk`` is a 0-1 ratio. Chalky measures use
    eligible valid kernels as the denominator and are null when there are none. The number of
    unmatched kernels is not recorded by the backend and is intentionally not reported.
    """

    model_config = ConfigDict(extra="forbid")

    run_id: UUID
    sample_id: UUID
    session_id: UUID
    image_pair_id: UUID
    model_arm: str
    quantification_paradigm: str
    created_at: datetime
    detected_count: int = Field(description="Kernel records in the run.")
    eligible_kernel_count: int
    eligible_valid_kernel_count: int = Field(description="Denominator of the chalky measures.")
    excluded_kernel_count: int
    invalid_kernel_count: int
    chalky_kernel_count: int | None = Field(
        description="Valid kernels with r_chalk >= 0.50; null when no valid kernels."
    )
    count_chalky_pct: float | None = Field(
        description="100 * chalky_kernel_count / eligible_valid_kernel_count (0-100); nullable."
    )
    mean_r_chalk: float | None = Field(
        description="Mean per-kernel chalk ratio of valid kernels (0-1); nullable."
    )
    area_weighted_chalky_pct: float | None = Field(
        description="100 * chalky pixels / grain pixels of valid kernels (0-100); nullable."
    )
    comparable_scale_verified: bool
    official_gravimetric_chalky_pct: float | None


class SampleSummaryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sample_id: UUID
    latest_run_summary: RunSummary | None = Field(
        description=(
            "Newest accessible sealed run matching the filters across the whole sample, "
            "independent of `after`; normally also items[0] on the first page."
        )
    )
    items: list[RunSummary] = Field(description="Per-run summaries, newest first (not pooled).")
    next_after: str | None
