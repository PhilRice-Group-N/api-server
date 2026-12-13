"""Provisional analytics summary and r_chalk histogram response schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict

TimeBucket = Literal["hour", "day", "week", "month"]


class AnalyticsDto(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AnalyticsMetrics(AnalyticsDto):
    run_count: int
    detected_count: int
    eligible_valid_kernel_count: int
    excluded_kernel_count: int
    invalid_kernel_count: int
    chalky_kernel_count: int | None
    count_chalky_pct: float | None
    mean_r_chalk: float | None


class AnalyticsBucketItem(AnalyticsMetrics):
    bucket_start: datetime
    cultivar_id: UUID | None
    cultivar_nsic_code: str | None
    cultivar_common_name: str | None
    device_id: UUID | None
    device_display_name: str | None
    model_arm: str


class AnalyticsGroupItem(AnalyticsMetrics):
    group_key: str | None
    group_label: str | None


class RChalkHistogramBin(AnalyticsDto):
    bin_start: float
    bin_end: float
    count: int


class AnalyticsSummaryResponse(AnalyticsMetrics):
    bucket: TimeBucket
    date_from: datetime | None
    date_to: datetime | None
    series: list[AnalyticsBucketItem]
    next_after: str | None
    by_cultivar: list[AnalyticsGroupItem]
    by_device: list[AnalyticsGroupItem]
    by_model_arm: list[AnalyticsGroupItem]
    r_chalk_histogram: list[RChalkHistogramBin]
