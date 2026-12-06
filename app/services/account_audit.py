"""Safe audit event construction for account lifecycle operations."""

from __future__ import annotations

import json
import logging
import re
from uuid import UUID, uuid4

from app.domain.identity_contract import (
    AuditAction,
    AuditEventRecord,
    AuditOutcome,
    Principal,
    UnitOfWork,
    UnitOfWorkFactory,
)

logger = logging.getLogger(__name__)


def append_event(
    scope: UnitOfWork,
    *,
    action: AuditAction,
    outcome: AuditOutcome,
    actor: Principal | None,
    entity_id: UUID | None,
    request_id: str | None,
    detail: dict[str, object] | None = None,
) -> None:
    """Append only explicitly supplied, allowlisted, non-sensitive event data."""
    _validate_detail(action, detail)
    event = AuditEventRecord(
        id=uuid4(),
        occurred_at=scope.db_decision_time(),
        actor_type="user" if actor is not None else "system",
        actor_id=actor.user_id if actor is not None else None,
        action=action,
        entity_type="user" if entity_id is not None else None,
        entity_id=str(entity_id) if entity_id is not None else None,
        outcome=outcome,
        request_id=request_id,
        detail=detail,
    )
    scope.audit.append(event)


def _validate_detail(action: AuditAction, detail: dict[str, object] | None) -> None:
    allowed_keys = {
        "user.created": frozenset(),
        "user.updated": frozenset({"version"}),
        "user.role_changed": frozenset({"version"}),
        "user.deactivated": frozenset({"version"}),
        "user.reactivated": frozenset({"version"}),
        "user.link_failed": frozenset({"reason"}),
        "system.bootstrap_admin": frozenset({"authorization_ref"}),
        "system.admin_recovered": frozenset({"authorization_ref", "method"}),
        "system.admin_deactivated_by_recovery": frozenset({"authorization_ref"}),
        "auth.account_not_provisioned": frozenset(),
        "auth.account_inactive": frozenset(),
        "authz.forbidden": frozenset({"reason"}),
    }
    fields = allowed_keys[action]
    if detail is None:
        return
    if not isinstance(detail, dict) or not set(detail).issubset(fields):
        raise ValueError("Audit detail contains a non-allowlisted field.")
    if "version" in detail and (
        isinstance(detail["version"], bool)
        or not isinstance(detail["version"], int)
        or detail["version"] < 1
    ):
        raise ValueError("Audit version must be a positive integer.")
    if "authorization_ref" in detail and not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,119}", str(detail["authorization_ref"])
    ):
        raise ValueError("Audit authorization reference is invalid.")
    if "method" in detail and detail["method"] not in {"promote", "reactivate", "link-new"}:
        raise ValueError("Audit recovery method is invalid.")
    if "reason" in detail and detail["reason"] not in {
        "provider_unavailable",
        "not_found",
        "email_mismatch",
        "email_unconfirmed",
        "banned",
        "anonymous",
        "forbidden",
        "account_already_exists",
        "version_conflict",
        "last_admin",
    }:
        raise ValueError("Audit reason is invalid.")
    try:
        serialized = json.dumps(detail, separators=(",", ":"), ensure_ascii=True)
    except (TypeError, ValueError):
        raise ValueError("Audit detail must be JSON serializable.") from None
    if len(serialized.encode("utf-8")) > 4096:
        raise ValueError("Audit detail exceeds the allowed size.")


def best_effort_denial(
    factory: UnitOfWorkFactory,
    *,
    action: AuditAction,
    actor: Principal | None,
    entity_id: UUID | None,
    request_id: str | None,
    detail: dict[str, object] | None = None,
) -> None:
    """Write denial diagnostics separately; audit outages never mask the denial."""
    try:
        with factory.write() as scope:
            append_event(
                scope,
                action=action,
                outcome="denied",
                actor=actor,
                entity_id=entity_id,
                request_id=request_id,
                detail=detail,
            )
            scope.commit()
    except Exception:
        logger.warning(
            "Best-effort account denial audit failed",
            extra={"event_code": "account_audit.best_effort_write_failed"},
        )
        return
