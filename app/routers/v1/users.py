"""Admin-only Package L user lifecycle routes."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, Security
from fastapi.security import HTTPBearer

from app.domain.identity_contract import Principal
from app.errors import GrainVisionError, ServiceUnavailableError
from app.schemas.users import (
    LinkUserRequest,
    UpdateUserRequest,
    UserCreatedResponse,
    UserPageResponse,
    UserResponse,
    user_response,
)
from app.security.dependencies import require_roles
from app.services.account_lifecycle import (
    AccountLifecycleService,
    LifecycleError,
    encode_cursor,
)

bearer_scheme = HTTPBearer(auto_error=False)
router = APIRouter(
    prefix="/v1/users",
    tags=["users"],
    dependencies=[Security(bearer_scheme)],
)

get_admin_principal = require_roles("admin")


def get_account_service(request: Request) -> AccountLifecycleService:
    factory = getattr(request.app.state, "identity_uow_factory", None)
    if factory is None:
        raise ServiceUnavailableError("User service is not configured.")
    provider = request.app.state.auth_admin
    return AccountLifecycleService(
        factory,
        provider,
        sole_admin_auth_user_id=request.app.state.settings.sole_admin_auth_user_id,
    )


def _raise_http(exc: LifecycleError) -> None:
    if exc.code == "auth_provider_unavailable":
        raise ServiceUnavailableError(
            exc.message,
            error_code=exc.code,
            details=exc.details,
            headers={"Retry-After": "30"},
        ) from None
    raise GrainVisionError(
        exc.message,
        error_code=exc.code,
        status_code=exc.status_code,
        details=exc.details,
    ) from None


@router.get("", response_model=UserPageResponse)
def list_users(
    service: Annotated[AccountLifecycleService, Depends(get_account_service)],
    _principal: Annotated[Principal, Depends(get_admin_principal)],
    after: str | None = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    role: str | None = None,
    is_active: bool | None = None,
) -> UserPageResponse:
    if role is not None and role not in {"admin", "researcher", "operator", "evaluator"}:
        raise GrainVisionError(
            "Request validation failed.",
            error_code="validation_error",
            status_code=422,
            details={
                "errors": [
                    {
                        "type": "literal_error",
                        "loc": ["query", "role"],
                        "msg": "Input should be a valid role.",
                    }
                ]
            },
        )
    try:
        page = service.list_users(limit=limit, after=after, role=role, is_active=is_active)
    except LifecycleError as exc:
        _raise_http(exc)
    next_cursor = encode_cursor(*page.next_after) if page.next_after else None
    return UserPageResponse(
        items=[user_response(row) for row in page.items], next_after=next_cursor
    )


@router.post("", response_model=UserCreatedResponse, status_code=201)
def link_user(
    body: LinkUserRequest,
    request: Request,
    response: Response,
    service: Annotated[AccountLifecycleService, Depends(get_account_service)],
    principal: Annotated[Principal, Depends(get_admin_principal)],
) -> UserCreatedResponse:
    try:
        record, replayed = service.link(
            auth_user_id=body.auth_user_id,
            expected_email=body.expected_email,
            display_name=body.display_name,
            role=body.role,
            actor=principal,
            request_id=getattr(request.state, "request_id", None),
        )
    except LifecycleError as exc:
        _raise_http(exc)
    if replayed:
        response.status_code = 200
    else:
        response.headers["Location"] = f"/v1/users/{record.id}"
    return UserCreatedResponse(user=user_response(record), operation_id=None)


@router.get("/{user_id}", response_model=UserResponse)
def get_user(
    user_id: UUID,
    service: Annotated[AccountLifecycleService, Depends(get_account_service)],
    _principal: Annotated[Principal, Depends(get_admin_principal)],
) -> UserResponse:
    try:
        return user_response(service.get(user_id))
    except LifecycleError as exc:
        _raise_http(exc)


@router.patch("/{user_id}", response_model=UserResponse)
def patch_user(
    user_id: UUID,
    body: UpdateUserRequest,
    request: Request,
    service: Annotated[AccountLifecycleService, Depends(get_account_service)],
    principal: Annotated[Principal, Depends(get_admin_principal)],
) -> UserResponse:
    try:
        record = service.patch(
            user_id=user_id,
            expected_version=body.expected_version,
            display_name=body.display_name,
            role=body.role,
            is_active=body.is_active,
            actor=principal,
            request_id=getattr(request.state, "request_id", None),
        )
    except LifecycleError as exc:
        _raise_http(exc)
    return user_response(record)
