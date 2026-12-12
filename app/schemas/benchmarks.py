"""Provisional research report ingest and read contract."""

from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

Hash = str


class StrictModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", json_schema_extra={"x-contract-status": "implemented-provisional"}
    )


class MetricIn(StrictModel):
    model_artifact_id: UUID | None = None
    model_family: str = Field(min_length=1)
    model_arm: str = Field(min_length=1)
    quantification_paradigm: str | None = Field(default=None, min_length=1)
    seed: int | None = Field(default=None, ge=0, le=2147483647, strict=True)
    split: Literal["val", "test"]
    stratum: str = Field(min_length=1)
    evaluation_unit: Literal["sample", "kernel", "instance"]
    population: Literal[
        "matched_kernels", "end_to_end_reference", "end_to_end_predictions", "all_samples"
    ]
    n_denominator: int = Field(ge=0, le=2147483647, strict=True)
    metric_name: Literal[
        "mask_map50",
        "mask_map50_95",
        "chalky_iou",
        "dice",
        "r_chalk_mae",
        "accuracy",
        "sensitivity",
        "specificity",
        "f1",
        "cohen_kappa",
        "coverage",
        "registration_residual_px",
    ]
    value: float = Field(allow_inf_nan=False, strict=True)
    ci_low: float | None = Field(default=None, allow_inf_nan=False, strict=True)
    ci_high: float | None = Field(default=None, allow_inf_nan=False, strict=True)
    n_samples: int | None = Field(default=None, ge=0, le=2147483647, strict=True)
    n_kernels: int | None = Field(default=None, ge=0, le=2147483647, strict=True)


class ReportIn(StrictModel):
    dataset_version_tag: str = Field(min_length=1)
    manifest_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    split_strategy: str = Field(min_length=1)
    rights_confirmation_ref: str | None = None
    gate: Literal["3A", "3B"]
    experiment_label: str = Field(min_length=1)
    report_version: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    producer_git_sha: str = Field(pattern=r"^[0-9a-f]{40}$")
    ai_core_version: str = Field(min_length=1)
    reference_snapshot_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    metrics: list[MetricIn] = Field(min_length=1)


class BenchmarkMetric(MetricIn):
    """Stored metric as served; same fields as the provisional ingest contract."""


class BenchmarkRecord(StrictModel):
    report_id: UUID
    report_sha256: str
    dataset_version_id: UUID
    dataset_version_tag: str
    manifest_sha256: str
    reference_snapshot_sha256: str
    producer_git_sha: str
    ai_core_version: str
    gate: Literal["3A", "3B"]
    experiment_label: str
    report_version: str
    metric: BenchmarkMetric


class BenchmarksResponse(StrictModel):
    items: list[BenchmarkRecord]
