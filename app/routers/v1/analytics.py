"""Authenticated provisional analytics summary routes."""

from __future__ import annotations

from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Security
from fastapi.security import HTTPBearer
from pydantic import AwareDatetime

from app.domain.identity_contract import Principal
from app.errors import GrainVisionError, ServiceUnavailableError
from app.schemas.analytics import AnalyticsSummaryResponse, TimeBucket
from app.security.dependencies import require_roles
from app.services.analytics import AnalyticsError, AnalyticsService

router = APIRouter(
    prefix="/v1/analytics",
    tags=["analytics"],
    dependencies=[Security(HTTPBearer(auto_error=False))],
)
_can_read = require_roles("admin", "researcher", "operator")


def _service(request: Request) -> AnalyticsService:
    factory = getattr(request.app.state, "session_factory", None)
    if factory is None:
        raise ServiceUnavailableError("Analytics service is not configured.")
    return AnalyticsService(factory)


@router.get("/summary", response_model=AnalyticsSummaryResponse)
def get_analytics_summary(
    request: Request,
    principal: Annotated[Principal, Depends(_can_read)],
    bucket: Annotated[TimeBucket, Query()] = "day",
    created_from: Annotated[
        AwareDatetime | None,
        Query(
            alias="from",
            description="Inclusive lower bound on run creation time (aware ISO-8601).",
        ),
    ] = None,
    created_to: Annotated[
        AwareDatetime | None,
        Query(
            alias="to",
            description="Exclusive upper bound on run creation time (aware ISO-8601).",
        ),
    ] = None,
    cultivar_id: UUID | None = None,
    device_id: UUID | None = None,
    model_arm: Annotated[
        Literal["A_rgb", "B_nir", "C_dual_branch", "D_4ch_early_fusion"] | None, Query()
    ] = None,
    sample_id: UUID | None = None,
    after: str | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> AnalyticsSummaryResponse:
    """Return time-bucketed chalkiness analytics, group breakdowns, and r_chalk histogram."""
    try:
        return _service(request).summary(
            principal,
            bucket=bucket,
            created_from=created_from,
            created_to=created_to,
            cultivar_id=cultivar_id,
            device_id=device_id,
            model_arm=model_arm,
            sample_id=sample_id,
            after=after,
            limit=limit,
        )
    except AnalyticsError as exc:
        raise GrainVisionError(
            exc.message, error_code=exc.code, status_code=exc.status_code
        ) from None
