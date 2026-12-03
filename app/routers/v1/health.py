"""GET /v1/health endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Request, Response, status

from app import __version__
from app.schemas.health import HealthResponse
from app.services.health import get_health_status

router = APIRouter(prefix="/v1", tags=["health"])


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Service and database health check",
)
def read_health(request: Request, response: Response) -> HealthResponse:
    """Return service version, database reachability, and Alembic migration status."""
    health = get_health_status(request.app.state.db_engine, app_version=__version__)
    if not health.database_reachable:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return health
