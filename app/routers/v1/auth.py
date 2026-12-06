"""Human authentication routes."""

from typing import Annotated

from fastapi import APIRouter, Depends, Security
from fastapi.security import HTTPBearer

from app.domain.identity_contract import Principal
from app.errors import ErrorEnvelope
from app.schemas.auth import AuthMeResponse
from app.security.dependencies import get_principal

router = APIRouter(prefix="/v1/auth", tags=["auth"])
bearer_scheme = HTTPBearer(auto_error=False)

_AUTH_ERRORS = {
    401: {
        "model": ErrorEnvelope,
        "description": "Missing, malformed, expired, or invalid bearer token.",
        "headers": {"WWW-Authenticate": {"schema": {"type": "string"}}},
    },
    403: {"model": ErrorEnvelope, "description": "The local account or role is not permitted."},
    503: {
        "model": ErrorEnvelope,
        "description": "Authentication key service or database is unavailable.",
        "headers": {"Retry-After": {"schema": {"type": "string"}}},
    },
}


@router.get(
    "/me",
    response_model=AuthMeResponse,
    dependencies=[Security(bearer_scheme)],
    responses=_AUTH_ERRORS,
)
def auth_me(
    principal: Annotated[Principal, Depends(get_principal)],
) -> AuthMeResponse:
    return AuthMeResponse(
        id=principal.user_id,
        display_name=principal.display_name,
        role=principal.role,
        is_active=True,
    )
