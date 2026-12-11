"""Provisional run read projections."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel


class RunStatus(BaseModel):
    run_id: UUID
    job_id: UUID
    image_pair_id: UUID
    status: str
    created_at: datetime
    finished_at: datetime | None
    sealed: bool


class RunsPage(BaseModel):
    items: list[RunStatus]
    next_after: str | None


class KernelsPage(BaseModel):
    items: list[dict[str, Any]]
    next_after: int | None


class RunManifest(BaseModel):
    run_id: UUID
    manifest: dict[str, Any]
    inference_location: str
    config_sha256: str
    artifact_sha256: str
    assets: dict[str, str]


class ExportFormat(BaseModel):
    format: Literal["json", "csv"]
