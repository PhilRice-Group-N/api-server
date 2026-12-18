"""Safe, injectable local-only bootstrap and break-glass admin operations."""

from __future__ import annotations

import re
import time
import unicodedata
from dataclasses import dataclass
from uuid import UUID, uuid4

from app.domain.identity_contract import (
    AuthAdminPort,
    ProviderIdentity,
    ProviderLookup,
    UniquenessConflict,
    UnitOfWorkFactory,
    UserChanges,
    UserRecord,
)
from app.services.account_audit import append_event

_AUTHORIZATION_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,119}$")


@dataclass(slots=True)
class AdminOperationError(Exception):
    code: str


def bootstrap_admin(
    factory: UnitOfWorkFactory,
    provider: AuthAdminPort,
    *,
    auth_user_id: UUID,
    expected_email: str,
    display_name: str,
    authorization_ref: str,
    sole_admin_auth_user_id: UUID | None = None,
) -> UUID:
    """Link the explicitly owner-authorized first admin exactly once."""
    _validate_admin_input(authorization_ref, display_name)
    if sole_admin_auth_user_id is not None and auth_user_id != sole_admin_auth_user_id:
        raise AdminOperationError("sole_admin_required")
    identity = _verified_identity(_provider_lookup(provider, auth_user_id), expected_email)
    with factory.write() as scope:
        scope.acquire_admin_guard()
        if scope.users.bootstrap_exists():
            raise AdminOperationError("bootstrap_already_used")
        if scope.users.by_auth_uid(auth_user_id) is not None:
            raise AdminOperationError("identity_already_linked")
        now = scope.db_decision_time()
        record = UserRecord(
            id=uuid4(),
            auth_user_id=identity.auth_user_id,
            display_name=_normalize_name(display_name),
            role="admin",
            is_active=True,
            creation_source="bootstrap",
            bootstrap_slot=1,
            created_by_user_id=None,
            created_at=now,
            updated_at=now,
            deactivated_at=None,
            deactivated_by_user_id=None,
            version=1,
        )
        try:
            scope.users.insert(record)
        except UniquenessConflict as exc:
            if exc.constraint == "bootstrap_slot":
                raise AdminOperationError("bootstrap_already_used") from None
            raise AdminOperationError("identity_already_linked") from None
        append_event(
            scope,
            action="system.bootstrap_admin",
            outcome="success",
            actor=None,
            entity_id=record.id,
            request_id=None,
            detail={"authorization_ref": authorization_ref},
        )
        scope.commit()
    return record.id


def recover_admin(
    factory: UnitOfWorkFactory,
    provider: AuthAdminPort,
    *,
    action: str,
    authorization_ref: str,
    target_user_id: UUID | None = None,
    auth_user_id: UUID | None = None,
    expected_email: str | None = None,
    display_name: str | None = None,
    deactivate_stranded: bool = False,
    confirmation: bool = False,
    sole_admin_auth_user_id: UUID | None = None,
    monotonic=time.monotonic,
) -> UUID:
    """Recover admin access after bounded out-of-lock provider verification."""
    _validate_authorization_ref(authorization_ref)
    if not confirmation:
        raise AdminOperationError("confirmation_required")
    if action not in {"promote", "reactivate", "link-new"}:
        raise AdminOperationError("invalid_recovery_action")
    if action == "link-new":
        if auth_user_id is None or expected_email is None or display_name is None:
            raise AdminOperationError("recovery_target_required")
        if sole_admin_auth_user_id is not None and auth_user_id != sole_admin_auth_user_id:
            raise AdminOperationError("sole_admin_required")
        _validate_admin_input(authorization_ref, display_name)
    elif target_user_id is None:
        raise AdminOperationError("recovery_target_required")

    started = monotonic()
    with factory.read() as scope:
        admin_snapshot = dict(scope.users.active_admin_versions())
        target_snapshot = scope.users.get(target_user_id) if target_user_id is not None else None
    if target_user_id is not None and target_snapshot is None:
        raise AdminOperationError("recovery_target_missing")
    if (
        sole_admin_auth_user_id is not None
        and target_snapshot is not None
        and target_snapshot.auth_user_id != sole_admin_auth_user_id
    ):
        raise AdminOperationError("sole_admin_required")

    verified_admins: dict[UUID, bool] = {}
    for user_id in admin_snapshot:
        record = target_snapshot if target_snapshot and target_snapshot.id == user_id else None
        if record is None:
            with factory.read() as scope:
                record = scope.users.get(user_id)
        if record is None:
            raise AdminOperationError("recovery_snapshot_changed")
        lookup = _provider_lookup(provider, record.auth_user_id)
        if lookup.outcome in {"unavailable", "inconclusive"}:
            raise AdminOperationError("provider_unavailable")
        verified_admins[user_id] = _provider_usable(lookup)
    if any(verified_admins.values()):
        raise AdminOperationError("active_admin_usable")

    candidate: ProviderIdentity | None = None
    if action == "link-new":
        assert auth_user_id is not None and expected_email is not None
        candidate = _verified_identity(_provider_lookup(provider, auth_user_id), expected_email)
    elif target_snapshot is not None:
        candidate = _verified_identity(_provider_lookup(provider, target_snapshot.auth_user_id))

    if monotonic() - started > 60:
        raise AdminOperationError("verification_expired")

    with factory.write() as scope:
        scope.acquire_admin_guard()
        if monotonic() - started > 60:
            raise AdminOperationError("verification_expired")
        if dict(scope.users.active_admin_versions()) != admin_snapshot:
            raise AdminOperationError("recovery_snapshot_changed")
        now = scope.db_decision_time()
        recovered: UserRecord
        if action == "link-new":
            assert candidate is not None and display_name is not None
            if scope.users.by_auth_uid(candidate.auth_user_id) is not None:
                raise AdminOperationError("identity_already_linked")
            recovered = UserRecord(
                id=uuid4(),
                auth_user_id=candidate.auth_user_id,
                display_name=_normalize_name(display_name),
                role="admin",
                is_active=True,
                creation_source="recovery",
                bootstrap_slot=None,
                created_by_user_id=None,
                created_at=now,
                updated_at=now,
                deactivated_at=None,
                deactivated_by_user_id=None,
                version=1,
            )
            try:
                scope.users.insert(recovered)
            except UniquenessConflict:
                raise AdminOperationError("identity_already_linked") from None
        else:
            assert target_user_id is not None and target_snapshot is not None
            current = scope.users.get(target_user_id)
            if current is None or current.version != target_snapshot.version:
                raise AdminOperationError("recovery_snapshot_changed")
            if action == "promote" and not current.is_active:
                raise AdminOperationError("target_not_active")
            if action == "reactivate" and current.is_active:
                raise AdminOperationError("target_already_active")
            if action == "promote" and current.role == "admin":
                raise AdminOperationError("target_already_admin")
            if action == "reactivate" and current.role != "admin":
                raise AdminOperationError("target_not_admin")
            recovered = scope.users.update_if_version(
                target_user_id,
                current.version,
                UserChanges(role="admin", is_active=True if action == "reactivate" else None),
                now,
                actor_user_id=None,
            )

        if deactivate_stranded:
            for stranded_id, is_usable in verified_admins.items():
                if is_usable or stranded_id == recovered.id:
                    continue
                stranded = scope.users.get(stranded_id)
                if stranded is None or not stranded.is_active or stranded.role != "admin":
                    raise AdminOperationError("recovery_snapshot_changed")
                scope.users.update_if_version(
                    stranded.id,
                    admin_snapshot[stranded_id],
                    UserChanges(is_active=False),
                    now,
                    actor_user_id=None,
                )
                append_event(
                    scope,
                    action="system.admin_deactivated_by_recovery",
                    outcome="success",
                    actor=None,
                    entity_id=stranded.id,
                    request_id=None,
                    detail={"authorization_ref": authorization_ref},
                )
        if not scope.users.active_admin_versions():
            raise AdminOperationError("last_admin_invariant")
        append_event(
            scope,
            action="system.admin_recovered",
            outcome="success",
            actor=None,
            entity_id=recovered.id,
            request_id=None,
            detail={"authorization_ref": authorization_ref, "method": action},
        )
        scope.commit()
    return recovered.id


def _verified_identity(
    lookup: ProviderLookup, expected_email: str | None = None
) -> ProviderIdentity:
    if lookup.outcome in {"unavailable", "inconclusive"}:
        raise AdminOperationError("provider_unavailable")
    identity = lookup.identity
    if lookup.outcome != "verified" or identity is None or not _provider_usable(lookup):
        raise AdminOperationError("provider_identity_ineligible")
    if expected_email is not None and _normalize_email(
        identity.email_normalized
    ) != _normalize_email(expected_email):
        raise AdminOperationError("provider_identity_ineligible")
    return identity


def _provider_lookup(provider: AuthAdminPort, auth_user_id: UUID) -> ProviderLookup:
    try:
        return provider.get_user(auth_user_id)
    except Exception:
        raise AdminOperationError("provider_unavailable") from None


def _provider_usable(lookup: ProviderLookup) -> bool:
    identity = lookup.identity
    return bool(
        lookup.outcome == "verified"
        and identity is not None
        and identity.email_confirmed
        and not identity.banned
        and not identity.deleted
        and not identity.anonymous
    )


def _validate_admin_input(authorization_ref: str, display_name: str) -> None:
    _validate_authorization_ref(authorization_ref)
    if not 1 <= len(_normalize_name(display_name)) <= 120:
        raise AdminOperationError("invalid_display_name")


def _validate_authorization_ref(value: str) -> None:
    if not _AUTHORIZATION_REF.fullmatch(value):
        raise AdminOperationError("invalid_authorization_ref")


def _normalize_email(value: str) -> str:
    return value.strip().casefold()


def _normalize_name(value: str) -> str:
    return unicodedata.normalize("NFC", value.strip())
