"""Provisional D7 sample routes; frontend contract agreement is pending."""

from __future__ import annotations

from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, Security
from fastapi.security import HTTPBearer

from app.domain.identity_contract import Principal
from app.errors import ErrorEnvelope, GrainVisionError, ServiceUnavailableError
from app.schemas.capture import (
    CreateSampleRequest,
    SamplePageResponse,
    SampleResponse,
    sample_response,
)
from app.schemas.results import SampleSummaryResponse
from app.security.dependencies import require_roles
from app.services.capture_registry import CaptureError, SampleService, encode_cursor
from app.services.results import ResultReadError, ResultsService

bearer_scheme = HTTPBearer(auto_error=False)
router = APIRouter(prefix="/v1/samples", tags=["samples"], dependencies=[Security(bearer_scheme)])

_can_use = require_roles("admin", "researcher", "operator")


def _service(request: Request) -> SampleService:
    factory = getattr(request.app.state, "capture_uow_factory", None)
    if factory is None:
        raise ServiceUnavailableError("Capture service is not configured.")
    return SampleService(factory, request.app.state.identity_uow_factory)


def _raise_http(exc: CaptureError) -> None:
    raise GrainVisionError(
        exc.message, error_code=exc.code, status_code=exc.status_code, details=exc.details
    ) from None


@router.post("", response_model=SampleResponse, status_code=201)
def create_sample(
    body: CreateSampleRequest,
    request: Request,
    response: Response,
    service: Annotated[SampleService, Depends(_service)],
    principal: Annotated[Principal, Depends(_can_use)],
) -> SampleResponse:
    """Provisional D7: register or replay a physical sample."""
    try:
        record, replayed = service.create(
            principal, body, request_id=getattr(request.state, "request_id", None)
        )
    except CaptureError as exc:
        _raise_http(exc)
    if replayed:
        response.status_code = 200
    return sample_response(record)


@router.get("", response_model=SamplePageResponse)
def list_samples(
    service: Annotated[SampleService, Depends(_service)],
    _principal: Annotated[Principal, Depends(_can_use)],
    after: str | None = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    include_archived: bool = False,
) -> SamplePageResponse:
    """Provisional D7: list samples, excluding archived rows by default."""
    try:
        page = service.list(after=after, limit=limit, include_archived=include_archived)
    except CaptureError as exc:
        _raise_http(exc)
    return SamplePageResponse(
        items=[sample_response(item) for item in page.items],
        next_after=encode_cursor(*page.next_after) if page.next_after else None,
    )


@router.get("/{sample_id}", response_model=SampleResponse)
def get_sample(
    sample_id: UUID,
    service: Annotated[SampleService, Depends(_service)],
    _principal: Annotated[Principal, Depends(_can_use)],
) -> SampleResponse:
    """Provisional D7: retrieve a sample, including an archived row."""
    try:
        return sample_response(service.get(sample_id))
    except CaptureError as exc:
        _raise_http(exc)


@router.get(
    "/{sample_id}/summary",
    response_model=SampleSummaryResponse,
    responses={
        401: {"model": ErrorEnvelope, "description": "Missing or invalid bearer token."},
        403: {"model": ErrorEnvelope, "description": "Role or run access not permitted."},
        404: {"model": ErrorEnvelope, "description": "Sample unknown, or run_id not in sample."},
        503: {"model": ErrorEnvelope, "description": "Result service unavailable."},
    },
)
def get_sample_summary(
    sample_id: UUID,
    request: Request,
    principal: Annotated[Principal, Depends(_can_use)],
    model_arm: Annotated[
        Literal["A_rgb", "B_nir", "C_dual_branch", "D_4ch_early_fusion"] | None, Query()
    ] = None,
    run_id: UUID | None = None,
    after: str | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> SampleSummaryResponse:
    """List core-computed chalkiness summaries of accessible sealed runs of a sample.

    One summary per run; this is not a pooled whole-sample result (open decision OD-06).
    """
    factory = getattr(request.app.state, "session_factory", None)
    if factory is None:
        raise ServiceUnavailableError("Result service is not configured.")
    try:
        return ResultsService(factory).sample_summary(
            sample_id,
            principal,
            model_arm=model_arm,
            run_id=run_id,
            after=after,
            limit=limit,
        )
    except ResultReadError as exc:
        message = (
            "Sample or run summary is unavailable."
            if exc.status_code == 404
            else "Request validation failed."
            if exc.status_code == 422
            else "This action is not permitted."
        )
        raise GrainVisionError(
            message,
            error_code=exc.code,
            status_code=exc.status_code,
        ) from None
