"""Health check service bridging routers to database health inspection."""

from __future__ import annotations

from sqlalchemy import Engine

from app.db.health import check_database_health
from app.schemas.health import HealthResponse


def get_health_status(engine: Engine, *, app_version: str) -> HealthResponse:
    """Evaluate database connectivity and Alembic revision alignment."""
    db_health = check_database_health(engine)
    overall_status = "ok" if (db_health.reachable and db_health.up_to_date) else "degraded"
    return HealthResponse(
        status=overall_status,
        app_version=app_version,
        database_reachable=db_health.reachable,
        alembic_current_revision=db_health.current_revision,
        alembic_head_revision=db_health.head_revision,
        alembic_up_to_date=db_health.up_to_date,
    )
