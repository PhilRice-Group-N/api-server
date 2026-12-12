"""Protected immutable benchmark reads."""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Request, Security
from fastapi.security import HTTPBearer

from app.domain.identity_contract import Principal
from app.schemas.benchmarks import BenchmarksResponse
from app.security.dependencies import require_roles
from app.services.benchmarks import list_benchmarks

router = APIRouter(
    prefix="/v1/benchmarks",
    tags=["benchmarks"],
    dependencies=[Security(HTTPBearer(auto_error=False))],
)
_can_read = require_roles("admin", "researcher")


@router.get("", response_model=BenchmarksResponse, operation_id="list_benchmarks")
def get_benchmarks(
    request: Request,
    _principal: Annotated[Principal, Depends(_can_read)],
    gate: Annotated[Literal["3A", "3B"] | None, Query()] = None,
) -> BenchmarksResponse:
    with request.app.state.session_factory() as session:
        return list_benchmarks(session, gate)
