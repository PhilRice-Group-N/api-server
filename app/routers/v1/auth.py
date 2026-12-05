"""Human authentication routes."""

from typing import Annotated

from fastapi import APIRouter, Depends

from app.domain.identity_contract import Principal
from app.schemas.auth import AuthMeResponse
from app.security.dependencies import get_principal

router = APIRouter(prefix="/v1/auth", tags=["auth"])


@router.get("/me", response_model=AuthMeResponse)
def auth_me(
    principal: Annotated[Principal, Depends(get_principal)],
) -> AuthMeResponse:
    return AuthMeResponse(
        id=principal.user_id,
        display_name=principal.display_name,
        role=principal.role,
        is_active=True,
    )
