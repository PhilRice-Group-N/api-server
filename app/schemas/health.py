"""Health endpoint response DTO."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel


class HealthResponse(BaseModel):
    """Response payload for GET /v1/health (contains no secrets or local paths)."""

    status: Literal["ok", "degraded"]
    app_version: str
    database_reachable: bool
    alembic_current_revision: str | None
    alembic_head_revision: str | None
    alembic_up_to_date: bool
    blob_store_ready: bool
