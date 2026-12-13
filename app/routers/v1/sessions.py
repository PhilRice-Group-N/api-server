"""Provisional D7 session routes; frontend contract agreement is pending."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, Security
from fastapi.security import HTTPBearer

from app.domain.capture_contract import DeviceCreator, UserCreator
from app.domain.identity_contract import DevicePrincipal, Principal
from app.errors import ErrorEnvelope, GrainVisionError, ServiceUnavailableError
from app.schemas.capture import (
    CreateSessionRequest,
    SessionPageResponse,
    SessionResponse,
    session_response,
)
from app.security.dependencies import require_roles
from app.security.device_auth import session_creator
from app.services.capture_registry import CaptureError, CaptureSessionService, encode_cursor

bearer_scheme = HTTPBearer(auto_error=False)
router = APIRouter(prefix="/v1/sessions", tags=["sessions"], dependencies=[Security(bearer_scheme)])

_can_use = require_roles("admin", "researcher", "operator")

_NAV_ERRORS = {
    401: {"model": ErrorEnvelope, "description": "Missing or invalid bearer token."},
    403: {"model": ErrorEnvelope, "description": "Role or session ownership not permitted."},
    404: {"model": ErrorEnvelope, "description": "Session was not found."},
    422: {"model": ErrorEnvelope, "description": "Invalid UUID, cursor or limit."},
    503: {"model": ErrorEnvelope, "description": "Storage unavailable."},
}


def _service(request: Request) -> CaptureSessionService:
    factory = getattr(request.app.state, "capture_uow_factory", None)
    if factory is None:
        raise ServiceUnavailableError("Capture service is not configured.")
    return CaptureSessionService(factory, request.app.state.identity_uow_factory)


def _raise_http(exc: CaptureError) -> None:
    raise GrainVisionError(
        exc.message, error_code=exc.code, status_code=exc.status_code, details=exc.details
    ) from None


@router.post("", response_model=SessionResponse, status_code=201)
def create_session(
    body: CreateSessionRequest,
    request: Request,
    response: Response,
    service: Annotated[CaptureSessionService, Depends(_service)],
    principal: Annotated[Principal | DevicePrincipal, Depends(session_creator)],
) -> SessionResponse:
    """Provisional D7: register or replay a capture session."""
    try:
        record, replayed = service.create(
            DeviceCreator(principal.device_id)
            if isinstance(principal, DevicePrincipal)
            else UserCreator(principal.user_id),
            body,
            request_id=getattr(request.state, "request_id", None),
        )
    except CaptureError as exc:
        _raise_http(exc)
    if replayed:
        response.status_code = 200
    return session_response(record)


@router.get("", response_model=SessionPageResponse, responses=_NAV_ERRORS)
def list_sessions(
    service: Annotated[CaptureSessionService, Depends(_service)],
    principal: Annotated[Principal, Depends(_can_use)],
    sample_id: UUID | None = None,
    after: str | None = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
) -> SessionPageResponse:
    """List capture sessions, optionally filtered by sample_id."""
    try:
        page = service.list(principal, sample_id=sample_id, after=after, limit=limit)
    except CaptureError as exc:
        _raise_http(exc)
    return SessionPageResponse(
        items=[session_response(item) for item in page.items],
        next_after=encode_cursor(*page.next_after) if page.next_after else None,
    )


@router.get("/{session_id}", response_model=SessionResponse)
def get_session(
    session_id: UUID,
    request: Request,
    service: Annotated[CaptureSessionService, Depends(_service)],
    principal: Annotated[Principal, Depends(_can_use)],
) -> SessionResponse:
    """Provisional D7: retrieve a capture session (operators: own sessions only)."""
    try:
        return session_response(
            service.get(
                session_id, principal, request_id=getattr(request.state, "request_id", None)
            )
        )
    except CaptureError as exc:
        _raise_http(exc)
