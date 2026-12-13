"""Staff evaluation management and blinded evaluator endpoints."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Security
from fastapi.responses import StreamingResponse
from fastapi.security import HTTPBearer

from app.domain.identity_contract import Principal
from app.errors import ErrorEnvelope, GrainVisionError
from app.schemas.evaluation import (
    AdjudicationCreate,
    AdjudicationTask,
    AgreementResponse,
    AssignmentCreate,
    BlindedTask,
    EvaluatorAssignmentsPage,
    IdResponse,
    MatchImport,
    ReferenceKernelCreate,
    SubmissionCreate,
)
from app.security.dependencies import require_roles
from app.services.assets import AssetError, AssetService
from app.services.evaluation import EvaluationError, EvaluationService

staff_router = APIRouter(
    prefix="/v1/evaluation",
    tags=["evaluation"],
    dependencies=[Security(HTTPBearer(auto_error=False))],
)
evaluator_router = APIRouter(
    prefix="/v1/evaluator",
    tags=["evaluator"],
    dependencies=[Security(HTTPBearer(auto_error=False))],
)
_staff = require_roles("admin", "researcher")
_evaluator = require_roles("evaluator")


def _service(request: Request) -> EvaluationService:
    return EvaluationService(
        request.app.state.session_factory, request.app.state.settings.evaluation_protocol_version
    )


def _call(operation):
    try:
        return operation()
    except EvaluationError as exc:
        default_message = (
            "Evaluation request is not permitted."
            if exc.status == 403
            else "Evaluation request is invalid."
        )
        raise GrainVisionError(
            exc.message or default_message,
            error_code=exc.code,
            status_code=exc.status,
            details=exc.details,
        ) from None


@staff_router.post("/reference-kernels", response_model=IdResponse, status_code=201)
def create_reference_kernel(
    body: ReferenceKernelCreate, request: Request, principal: Annotated[Principal, Depends(_staff)]
):
    return _call(lambda: _service(request).reference_kernel(body, principal.user_id))


@staff_router.post("/assignments", response_model=IdResponse, status_code=201)
def create_assignment(
    body: AssignmentCreate, request: Request, principal: Annotated[Principal, Depends(_staff)]
):
    return _call(lambda: _service(request).assignment(body, principal.user_id))


@staff_router.get("/agreement", response_model=list[AgreementResponse])
def get_agreement(
    request: Request, _principal: Annotated[Principal, Depends(_staff)], protocol_version: str
):
    return _call(lambda: _service(request).agreement(protocol_version))


@staff_router.post("/matches:import", status_code=201)
def import_matches(
    body: MatchImport, request: Request, _principal: Annotated[Principal, Depends(_staff)]
):
    return _call(lambda: _service(request).import_matches(body))


@evaluator_router.get(
    "/assignments",
    response_model=EvaluatorAssignmentsPage,
    responses={
        401: {"model": ErrorEnvelope, "description": "Authentication required."},
        403: {"model": ErrorEnvelope, "description": "Evaluator role required."},
        422: {"model": ErrorEnvelope, "description": "Request validation failed."},
    },
)
def list_assignments(
    request: Request,
    principal: Annotated[Principal, Depends(_evaluator)],
    after: str | None = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
):
    return _call(
        lambda: _service(request).list_assignments(principal.user_id, after=after, limit=limit)
    )


@evaluator_router.get("/tasks/{pair_id}/blinded", response_model=BlindedTask)
def get_blinded_task(
    pair_id: UUID, request: Request, principal: Annotated[Principal, Depends(_evaluator)]
):
    return _call(lambda: _service(request).blinded(principal.user_id, pair_id))


@evaluator_router.get("/assets/{assignment_id}/{kind}", response_class=StreamingResponse)
def get_evaluator_asset(
    assignment_id: UUID,
    kind: str,
    request: Request,
    principal: Annotated[Principal, Depends(_evaluator)],
):
    if kind not in {"rgb", "nir"}:
        raise GrainVisionError(
            "Evaluation request is not permitted.", error_code="forbidden", status_code=403
        )
    digest = _call(lambda: _service(request).asset_hash(principal.user_id, assignment_id, kind))
    service = AssetService(request.app.state.capture_uow_factory, request.app.state.blob_store)
    try:
        content = service.open_image(digest)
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
            "ETag": f'"{digest}"',
            "Cache-Control": "private, no-store",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; sandbox",
        },
    )


@evaluator_router.post("/submissions", response_model=IdResponse, status_code=201)
def create_submission(
    body: SubmissionCreate, request: Request, principal: Annotated[Principal, Depends(_evaluator)]
):
    return _call(lambda: _service(request).submission(principal.user_id, body))


@evaluator_router.get(
    "/adjudications/{assignment_id}/{reference_kernel_id}", response_model=AdjudicationTask
)
def get_adjudication(
    assignment_id: UUID,
    reference_kernel_id: UUID,
    request: Request,
    principal: Annotated[Principal, Depends(_evaluator)],
):
    return _call(
        lambda: _service(request).adjudication_task(
            principal.user_id, assignment_id, reference_kernel_id
        )
    )


@evaluator_router.post("/adjudications", response_model=IdResponse, status_code=201)
def create_adjudication(
    body: AdjudicationCreate, request: Request, principal: Annotated[Principal, Depends(_evaluator)]
):
    return _call(lambda: _service(request).adjudication(principal.user_id, body))
