"""Provisional D7 cultivar routes; frontend contract agreement is pending."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Security
from fastapi.security import HTTPBearer

from app.domain.identity_contract import Principal
from app.errors import GrainVisionError, ServiceUnavailableError
from app.schemas.capture import (
    CreateCultivarRequest,
    CultivarPageResponse,
    CultivarResponse,
    cultivar_response,
)
from app.security.dependencies import require_roles
from app.services.capture_registry import CaptureError, CultivarService, encode_cursor

bearer_scheme = HTTPBearer(auto_error=False)
router = APIRouter(
    prefix="/v1/cultivars", tags=["cultivars"], dependencies=[Security(bearer_scheme)]
)

_can_read = require_roles("admin", "researcher", "operator")
_can_write = require_roles("admin", "researcher")


def _service(request: Request) -> CultivarService:
    factory = getattr(request.app.state, "capture_uow_factory", None)
    if factory is None:
        raise ServiceUnavailableError("Capture service is not configured.")
    return CultivarService(factory)


def _raise_http(exc: CaptureError) -> None:
    raise GrainVisionError(
        exc.message, error_code=exc.code, status_code=exc.status_code, details=exc.details
    ) from None


@router.post("", response_model=CultivarResponse, status_code=201)
def create_cultivar(
    body: CreateCultivarRequest,
    service: Annotated[CultivarService, Depends(_service)],
    _principal: Annotated[Principal, Depends(_can_write)],
) -> CultivarResponse:
    """Provisional D7: register a cultivar."""
    try:
        return cultivar_response(service.create(body))
    except CaptureError as exc:
        _raise_http(exc)


@router.get("", response_model=CultivarPageResponse)
def list_cultivars(
    service: Annotated[CultivarService, Depends(_service)],
    _principal: Annotated[Principal, Depends(_can_read)],
    after: str | None = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
) -> CultivarPageResponse:
    """Provisional D7: list cultivars in creation order."""
    try:
        page = service.list(after=after, limit=limit)
    except CaptureError as exc:
        _raise_http(exc)
    return CultivarPageResponse(
        items=[cultivar_response(item) for item in page.items],
        next_after=encode_cursor(*page.next_after) if page.next_after else None,
    )
