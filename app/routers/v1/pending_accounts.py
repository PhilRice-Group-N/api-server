"""Admin-only pending provider accounts route (022 §11.10, proposed)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Response, Security

from app.domain.identity_contract import Principal
from app.errors import GrainVisionError, ServiceUnavailableError
from app.schemas.pending_accounts import PendingAccountPageResponse, PendingAccountResponse
from app.security.dependencies import require_roles
from app.services.account_lifecycle import LifecycleError
from app.services.pending_accounts import PendingAccountsService, encode_pending_cursor

from .users import bearer_scheme

router = APIRouter(
    prefix="/v1/pending-accounts",
    tags=["pending-accounts"],
    dependencies=[Security(bearer_scheme)],
)

get_admin_principal = require_roles("admin")


def get_pending_service(request: Request) -> PendingAccountsService:
    factory = getattr(request.app.state, "identity_uow_factory", None)
    if factory is None:
        raise ServiceUnavailableError("User service is not configured.")
    return PendingAccountsService(factory, request.app.state.auth_admin)


@router.get("", response_model=PendingAccountPageResponse)
def list_pending_accounts(
    response: Response,
    service: Annotated[PendingAccountsService, Depends(get_pending_service)],
    _principal: Annotated[Principal, Depends(get_admin_principal)],
    after: str | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> PendingAccountPageResponse:
    try:
        page = service.list_pending(limit=limit, after=after)
    except LifecycleError as exc:
        headers = {"Retry-After": "30"} if exc.code == "auth_provider_unavailable" else None
        raise GrainVisionError(
            exc.message,
            error_code=exc.code,
            status_code=exc.status_code,
            details=exc.details,
            headers=headers,
        ) from None
    response.headers["Cache-Control"] = "no-store"
    return PendingAccountPageResponse(
        items=[
            PendingAccountResponse(
                auth_user_id=item.auth_user_id,
                email=item.email,
                provider=item.provider,
                created_at=item.created_at,
            )
            for item in page.items
        ],
        next_after=encode_pending_cursor(*page.next_after) if page.next_after else None,
    )
