"""Authenticated provisional run reads, sweeps, and sealed exports."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Path, Query, Request, Security
from fastapi.responses import StreamingResponse
from fastapi.security import HTTPBearer
from pydantic import AwareDatetime

from app.domain.identity_contract import DevicePrincipal, Principal
from app.errors import ErrorEnvelope, GrainVisionError, ServiceUnavailableError
from app.schemas.results import (
    KernelsPage,
    RunEnqueueRequest,
    RunEnqueueResponse,
    RunManifest,
    RunsPage,
    RunStatus,
    RunSummary,
)
from app.security.dependencies import require_roles
from app.services.assets import AssetError, AssetService
from app.services.job_queue import (
    IdempotencyKeyReuse,
    JobAccessError,
    JobRequestError,
    JobServiceUnavailable,
)
from app.services.results import ResultReadError, ResultsService
from app.services.run_submission import EdgeRunEligibilityError, submit_run

router = APIRouter(
    prefix="/v1/runs", tags=["runs"], dependencies=[Security(HTTPBearer(auto_error=False))]
)
_can_submit = require_roles("admin", "researcher", "operator")
_can_read = require_roles("admin", "researcher", "operator")


@router.post("", response_model=RunEnqueueResponse, status_code=202)
def enqueue_run(
    body: RunEnqueueRequest,
    request: Request,
    principal: Annotated[Principal, Depends(_can_submit)],
) -> RunEnqueueResponse:
    return submit_run_response(body, request, principal)


def submit_run_response(
    body: RunEnqueueRequest,
    request: Request,
    principal: Principal | DevicePrincipal,
    *,
    inference_location: str = "host_api",
) -> RunEnqueueResponse:
    engine = getattr(request.app.state, "db_engine", None)
    settings = getattr(request.app.state, "settings", None)
    if engine is None or settings is None:
        raise ServiceUnavailableError("Run submission is unavailable.")
    try:
        result = submit_run(
            engine, settings, principal, body, inference_location=inference_location
        )
    except EdgeRunEligibilityError as exc:
        raise GrainVisionError(
            "Run request is invalid.", error_code=exc.code, status_code=exc.status_code
        ) from None
    except IdempotencyKeyReuse:
        raise GrainVisionError(
            "Idempotency key was used for another request.",
            error_code="idempotency_key_reuse",
            status_code=409,
        ) from None
    except JobAccessError:
        raise GrainVisionError(
            "This action is not permitted.",
            error_code="forbidden",
            status_code=403,
        ) from None
    except JobServiceUnavailable:
        raise ServiceUnavailableError("Run submission is unavailable.") from None
    except JobRequestError as exc:
        raise GrainVisionError(
            "Run request is invalid.",
            error_code=exc.code,
            status_code=422,
        ) from None
    return RunEnqueueResponse(job_id=result.job_id, run_id=result.run_id, status=result.status)


def _service(request: Request) -> ResultsService:
    factory = getattr(request.app.state, "session_factory", None)
    if factory is None:
        raise ServiceUnavailableError("Result service is not configured.")
    return ResultsService(factory)


def _call(operation):
    try:
        return operation()
    except ResultReadError as exc:
        message = (
            "Run result is unavailable."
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


@router.get("", response_model=RunsPage)
def list_runs(
    request: Request,
    principal: Annotated[Principal, Depends(_can_read)],
    image_pair_id: UUID | None = None,
    sample_id: UUID | None = None,
    session_id: UUID | None = None,
    cultivar_id: UUID | None = None,
    device_id: UUID | None = None,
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
    status: Annotated[
        Literal["queued", "running", "succeeded", "failed", "cancelled"] | None, Query()
    ] = None,
    after: str | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> RunsPage:
    return _call(
        lambda: _service(request).history(
            principal,
            image_pair_id=image_pair_id,
            sample_id=sample_id,
            session_id=session_id,
            cultivar_id=cultivar_id,
            device_id=device_id,
            created_from=created_from,
            created_to=created_to,
            status=status,
            after=after,
            limit=limit,
        )
    )


@router.get("/{run_id}", response_model=RunStatus)
def get_run(
    run_id: UUID, request: Request, principal: Annotated[Principal, Depends(_can_read)]
) -> RunStatus:
    return _call(lambda: _service(request).status(run_id, principal))


@router.get("/{run_id}/kernels", response_model=KernelsPage)
def get_kernels(
    run_id: UUID,
    request: Request,
    principal: Annotated[Principal, Depends(_can_read)],
    after: Annotated[int | None, Query(ge=0)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    projection: Annotated[str, Query(pattern="^(full|summary)$")] = "full",
) -> KernelsPage:
    return _call(
        lambda: _service(request).kernels(
            run_id, principal, after=after, limit=limit, projection=projection
        )
    )


@router.get("/{run_id}/manifest", response_model=RunManifest)
def get_manifest(
    run_id: UUID, request: Request, principal: Annotated[Principal, Depends(_can_read)]
) -> RunManifest:
    return _call(lambda: _service(request).manifest(run_id, principal))


@router.get("/{run_id}/sweep")
def get_sweep(
    run_id: UUID, request: Request, principal: Annotated[Principal, Depends(_can_read)]
) -> dict:
    return _call(lambda: _service(request).sweep(run_id, principal))


@router.get(
    "/{run_id}/summary",
    response_model=RunSummary,
    responses={
        401: {"model": ErrorEnvelope, "description": "Missing or invalid bearer token."},
        403: {"model": ErrorEnvelope, "description": "Role or run access not permitted."},
        404: {"model": ErrorEnvelope, "description": "Run not found or not sealed."},
        503: {"model": ErrorEnvelope, "description": "Result service unavailable."},
    },
)
def get_run_summary(
    run_id: UUID, request: Request, principal: Annotated[Principal, Depends(_can_read)]
) -> RunSummary:
    """Core-computed chalkiness summary of one sealed run."""
    return _call(lambda: _service(request).run_summary(run_id, principal))


@router.get("/{run_id}/export.{format}", response_class=StreamingResponse)
def get_export(
    run_id: UUID,
    format: Annotated[str, Path(pattern="^(json|csv)$")],
    request: Request,
    principal: Annotated[Principal, Depends(_can_read)],
) -> StreamingResponse:
    data, digest = _call(lambda: _service(request).export(run_id, principal, format))
    media_type = "application/json" if format == "json" else "text/csv"
    return StreamingResponse(
        iter((data,)),
        media_type=media_type,
        headers={
            "Content-Length": str(len(data)),
            "ETag": f'"{digest}"',
            "Cache-Control": "private, no-store",
        },
    )


@router.get("/{run_id}/assets/{sha256}", response_class=StreamingResponse)
def get_run_asset(
    run_id: UUID,
    sha256: Annotated[str, Path(pattern=r"^[0-9a-f]{64}$")],
    request: Request,
    principal: Annotated[Principal, Depends(_can_read)],
) -> StreamingResponse:
    kind = _call(lambda: _service(request).asset_allowed(run_id, sha256, principal))
    asset_service = AssetService(
        request.app.state.capture_uow_factory, request.app.state.blob_store
    )
    try:
        content = (
            asset_service.open_source_manifest(sha256)
            if kind == "source_manifest"
            else asset_service.open_image(sha256)
        )
    except AssetError as exc:
        raise GrainVisionError(
            exc.message, error_code=exc.code, status_code=exc.status_code
        ) from None

    def stream() -> Iterator[bytes]:
        try:
            yield from content.iter_chunks()
        finally:
            content.close()

    return StreamingResponse(
        stream(),
        media_type=content.record.media_type,
        headers={
            "Content-Length": str(content.record.byte_size),
            "Cache-Control": "private, no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )
