"""Composable request authentication and local-role dependencies."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import get_args
from uuid import UUID, uuid4

from fastapi import Depends, Request

from app.domain.identity_contract import (
    AuditAction,
    AuditEventRecord,
    Principal,
    Role,
    StorageUnavailable,
    TokenFailure,
)
from app.errors import (
    DatabaseUnavailableError,
    ForbiddenError,
    GrainVisionError,
    UnauthorizedError,
)
from app.security.auth import HumanTokenVerifier

logger = logging.getLogger(__name__)


def _audit_denial(request: Request, *, action: AuditAction, actor_id: UUID | None = None) -> None:
    """Best-effort denial audit in a separate write transaction."""
    try:
        event = AuditEventRecord(
            id=uuid4(),
            occurred_at=datetime.now(UTC),
            actor_type="user",
            actor_id=actor_id,
            action=action,
            entity_type=None,
            entity_id=None,
            outcome="denied",
            request_id=getattr(request.state, "request_id", None),
            detail={},
        )
        with request.app.state.identity_uow_factory.write() as uow:
            uow.audit.append(event)
            uow.commit()
    except Exception:
        logger.warning("Best-effort authentication denial audit failed")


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
        _audit_denial(request, action="auth.account_not_provisioned")
        raise ForbiddenError(
            "Your login works, but no GrainVision account is set up.",
            error_code="account_not_provisioned",
        )
    if not user.is_active:
        _audit_denial(request, action="auth.account_inactive", actor_id=user.id)
        raise ForbiddenError(
            "This GrainVision account has been deactivated.", error_code="account_inactive"
        )
    principal = Principal(user.id, user.role, user.display_name, auth_user_id=user.auth_user_id)
    request.state.principal = principal
    return principal


get_principal.allowed_roles = frozenset(get_args(Role))  # type: ignore[attr-defined]


def require_roles(*roles: str):
    allowed = frozenset(roles)

    def dependency(
        request: Request,
        principal: Principal = Depends(get_principal),  # noqa: B008
    ) -> Principal:
        if principal.role not in allowed:
            _audit_denial(request, action="authz.forbidden", actor_id=principal.user_id)
            raise ForbiddenError("This action is not permitted.")
        if principal.role == "admin":
            settings = getattr(request.app.state, "settings", None)
            sole_admin_id = getattr(settings, "sole_admin_auth_user_id", None)
            if sole_admin_id is None or principal.auth_user_id != sole_admin_id:
                _audit_denial(request, action="authz.forbidden", actor_id=principal.user_id)
                raise ForbiddenError("This action is not permitted.")
        return principal

    dependency.allowed_roles = allowed  # type: ignore[attr-defined]
    return dependency
