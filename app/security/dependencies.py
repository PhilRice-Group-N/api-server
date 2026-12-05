"""Composable request authentication and local-role dependencies."""

from __future__ import annotations

from fastapi import Depends, Request

from app.domain.identity_contract import Principal, StorageUnavailable, TokenFailure
from app.errors import (
    DatabaseUnavailableError,
    ForbiddenError,
    GrainVisionError,
    UnauthorizedError,
)
from app.security.auth import HumanTokenVerifier


def get_principal(request: Request) -> Principal:
    verifier: HumanTokenVerifier = request.app.state.token_verifier
    try:
        token = verifier.verify(request.headers.get("Authorization"))
    except TokenFailure as exc:
        if exc.reason == "keys_unavailable":
            raise GrainVisionError(
                "Authentication key service is temporarily unavailable.",
                error_code="auth_keys_unavailable",
                status_code=503,
                headers={"Retry-After": "30"},
            ) from None
        if exc.reason in {"missing", "malformed", "expired"}:
            reason = exc.reason
        else:
            reason = "invalid"
        raise UnauthorizedError(
            "Authentication required.",
            details={"reason": reason},
            headers={"WWW-Authenticate": "Bearer"},
        ) from None

    try:
        with request.app.state.identity_uow_factory.read() as uow:
            user = uow.users.by_auth_uid(token.subject)
    except StorageUnavailable:
        raise DatabaseUnavailableError(
            "The database is temporarily unavailable.", headers={"Retry-After": "30"}
        ) from None
    if user is None:
        raise ForbiddenError(
            "Your login works, but no GrainVision account is set up.",
            error_code="account_not_provisioned",
        )
    if not user.is_active:
        raise ForbiddenError(
            "This GrainVision account has been deactivated.", error_code="account_inactive"
        )
    principal = Principal(user.id, user.role, user.display_name)
    request.state.principal = principal
    return principal


def require_roles(*roles: str):
    allowed = frozenset(roles)

    def dependency(principal: Principal = Depends(get_principal)) -> Principal:  # noqa: B008
        if principal.role not in allowed:
            raise ForbiddenError("This action is not permitted.")
        return principal

    return dependency
