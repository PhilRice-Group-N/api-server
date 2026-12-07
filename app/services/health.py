"""Health check service bridging routers to database and blob-store readiness inspection."""

from __future__ import annotations

from sqlalchemy import Engine

from app.db.health import check_database_health
from app.domain.storage_contract import BlobStore
from app.schemas.health import HealthResponse


def get_health_status(
    engine: Engine,
    blob_store: BlobStore,
    *,
    app_version: str,
) -> HealthResponse:
    """Evaluate database connectivity, Alembic revision alignment, and blob-store readiness."""
    db_health = check_database_health(engine)
    store_ready = blob_store.check_ready()
    overall_status = (
        "ok" if (db_health.reachable and db_health.up_to_date and store_ready) else "degraded"
    )
    return HealthResponse(
        status=overall_status,
        app_version=app_version,
        database_reachable=db_health.reachable,
        alembic_current_revision=db_health.current_revision,
        alembic_head_revision=db_health.head_revision,
        alembic_up_to_date=db_health.up_to_date,
        blob_store_ready=store_ready,
    )
