"""Package L user lifecycle rules, provider checks, concurrency and audit."""

from __future__ import annotations

import base64
import binascii
import json
import logging
import unicodedata
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID, uuid4

from app.domain.identity_contract import (
    AuditAction,
    AuthAdminPort,
    Page,
    PageQuery,
    Principal,
    ProviderLookup,
    RecordNotFound,
    StorageUnavailable,
    UniquenessConflict,
    UnitOfWorkFactory,
    UserChanges,
    UserRecord,
    VersionConflict,
)
from app.services.account_audit import append_event, best_effort_denial

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class LifecycleError(Exception):
    status_code: int
    code: str
    message: str
    details: dict[str, object]


class AccountLifecycleService:
    def __init__(
        self,
        factory: UnitOfWorkFactory,
        provider: AuthAdminPort,
        *,
        sole_admin_auth_user_id: UUID | None = None,
    ) -> None:
        self.factory = factory
        self.provider = provider
        self.sole_admin_auth_user_id = sole_admin_auth_user_id

    def get(self, user_id: UUID) -> UserRecord:
        try:
            with self.factory.read() as scope:
                record = scope.users.get(user_id)
        except StorageUnavailable:
            raise LifecycleError(
                503, "database_unavailable", "Database is unavailable.", {}
            ) from None
        if record is None:
            raise LifecycleError(404, "not_found", "User was not found.", {})
        return record

    def list(self, query: PageQuery) -> Page:
        try:
            with self.factory.read() as scope:
                return scope.users.page(query)
        except StorageUnavailable:
            raise LifecycleError(
                503, "database_unavailable", "Database is unavailable.", {}
            ) from None

    def list_users(
        self,
        *,
        limit: int,
        after: str | None,
        role: str | None,
        is_active: bool | None,
    ) -> Page:
        try:
            decoded_after = decode_cursor(after) if after is not None else None
        except ValueError:
            raise LifecycleError(
                422,
                "validation_error",
                "Request validation failed.",
                {
                    "errors": [
                        {
                            "type": "value_error",
                            "loc": ["query", "after"],
                            "msg": "Invalid pagination cursor.",
                        }
                    ]
                },
            ) from None
        return self.list(
            PageQuery(
                limit=limit,
                after=decoded_after,
                role=role,  # type: ignore[arg-type]
                is_active=is_active,
            )
        )

    def link(
        self,
        *,
        auth_user_id: UUID,
        expected_email: str,
        display_name: str,
        role: str,
        actor: Principal,
        request_id: str | None,
    ) -> tuple[UserRecord, bool]:
        if role == "admin" and (
            self.sole_admin_auth_user_id is None or auth_user_id != self.sole_admin_auth_user_id
        ):
            self._link_failure(actor, request_id, auth_user_id, "sole_admin_required", "denied")
            raise LifecycleError(
                403,
                "sole_admin_required",
                "Only the configured sole administrator may hold the admin role.",
                {},
            )
        try:
            lookup = self.provider.get_user(auth_user_id)
        except Exception:
            logger.warning(
                "Account provider identity lookup failed",
                extra={"event_code": "account_lifecycle.provider_lookup_failed"},
            )
            self._link_failure(actor, request_id, auth_user_id, "provider_unavailable", "error")
            raise LifecycleError(
                503,
                "auth_provider_unavailable",
                "Identity provider is temporarily unavailable.",
                {},
            ) from None

        reason = _verification_failure(lookup, expected_email)
        if reason is not None:
            if reason == "provider_unavailable":
                logger.warning(
                    "Account provider identity lookup failed",
                    extra={"event_code": "account_lifecycle.provider_lookup_failed"},
                )
            outcome = "error" if reason == "provider_unavailable" else "denied"
            self._link_failure(actor, request_id, auth_user_id, reason, outcome)
            if reason == "provider_unavailable":
                raise LifecycleError(
                    503,
                    "auth_provider_unavailable",
                    "Identity provider is temporarily unavailable.",
                    {},
                )
            raise LifecycleError(
                422,
                "identity_verification_failed",
                "The provider identity could not be verified.",
                {"reason": reason},
            )

        identity = lookup.identity
        assert identity is not None
        normalized_name = _validated_normalized_name(display_name)
        created: UserRecord | None = None
        replayed = False
        try:
            with self.factory.write() as scope:
                scope.acquire_admin_guard()
                self._require_current_admin(scope, actor, request_id, auth_user_id)
                existing = scope.users.by_auth_uid(auth_user_id)
                if existing is not None:
                    if (
                        existing.is_active
                        and existing.created_by_user_id == actor.user_id
                        and _normalize_name(existing.display_name) == normalized_name
                        and existing.role == role
                    ):
                        created = existing
                        replayed = True
                    else:
                        raise LifecycleError(
                            409,
                            "account_already_exists",
                            "This provider identity is already linked to a user.",
                            {"user_id": str(existing.id)},
                        )
                else:
                    now = scope.db_decision_time()
                    candidate = UserRecord(
                        id=uuid4(),
                        auth_user_id=identity.auth_user_id,
                        display_name=normalized_name,
                        role=role,  # type: ignore[arg-type]
                        is_active=True,
                        creation_source="admin",
                        bootstrap_slot=None,
                        created_by_user_id=actor.user_id,
                        created_at=now,
                        updated_at=now,
                        deactivated_at=None,
                        deactivated_by_user_id=None,
                        version=1,
                    )
                    try:
                        with scope.savepoint():
                            scope.users.insert(candidate)
                    except UniquenessConflict as conflict:
                        if conflict.constraint != "auth_user_id":
                            raise
                        existing = scope.users.by_auth_uid(auth_user_id)
                        if existing is not None and (
                            existing.is_active
                            and existing.created_by_user_id == actor.user_id
                            and _normalize_name(existing.display_name) == candidate.display_name
                            and existing.role == candidate.role
                        ):
                            created = existing
                            replayed = True
                        else:
                            raise LifecycleError(
                                409,
                                "account_already_exists",
                                "This provider identity is already linked to a user.",
                                {"user_id": str(existing.id)} if existing else {},
                            ) from None
                    if created is None:
                        append_event(
                            scope,
                            action="user.created",
                            outcome="success",
                            actor=actor,
                            entity_id=candidate.id,
                            request_id=request_id,
                        )
                        created = candidate
                scope.commit()
        except LifecycleError as exc:
            if exc.code in {"forbidden", "account_already_exists"}:
                existing_id = exc.details.get("user_id")
                best_effort_denial(
                    self.factory,
                    action="authz.forbidden",
                    actor=actor,
                    entity_id=UUID(existing_id) if isinstance(existing_id, str) else auth_user_id,
                    request_id=request_id,
                    detail={"reason": exc.code},
                )
            raise
        except VersionConflict as exc:
            raise LifecycleError(
                409,
                "version_conflict",
                "The user changed before this request could be applied.",
                {"expected_version": 1, "current_version": exc.current_version},
            ) from None
        except StorageUnavailable:
            raise LifecycleError(
                503, "database_unavailable", "Database is unavailable.", {}
            ) from None
        assert created is not None
        return created, replayed

    def patch(
        self,
        *,
        user_id: UUID,
        expected_version: int,
        display_name: str | None,
        role: str | None,
        is_active: bool | None,
        actor: Principal,
        request_id: str | None,
    ) -> UserRecord:
        normalized_name = (
            _validated_normalized_name(display_name) if display_name is not None else None
        )
        changes = UserChanges(display_name=normalized_name, role=role, is_active=is_active)  # type: ignore[arg-type]
        try:
            with self.factory.write() as scope:
                scope.acquire_admin_guard()
                self._require_current_admin(scope, actor, request_id, user_id)
                current = scope.users.get(user_id)
                if current is None:
                    raise LifecycleError(404, "not_found", "User was not found.", {})
                if current.version != expected_version:
                    raise LifecycleError(
                        409,
                        "version_conflict",
                        "The user changed before this request could be applied.",
                        {"expected_version": expected_version, "current_version": current.version},
                    )
                resulting_role = changes.role if changes.role is not None else current.role
                resulting_active = (
                    changes.is_active if changes.is_active is not None else current.is_active
                )
                if changes.role == "admin" and (
                    self.sole_admin_auth_user_id is None
                    or current.auth_user_id != self.sole_admin_auth_user_id
                ):
                    raise LifecycleError(
                        403,
                        "sole_admin_required",
                        "Only the configured sole administrator may hold the admin role.",
                        {},
                    )
                active_admins = scope.users.active_admin_versions()
                if (
                    current.role == "admin"
                    and current.is_active
                    and (resulting_role != "admin" or not resulting_active)
                    and len(active_admins) <= 1
                ):
                    raise LifecycleError(
                        409,
                        "last_admin",
                        "At least one active administrator must remain.",
                        {},
                    )
                if (
                    self.sole_admin_auth_user_id is not None
                    and current.auth_user_id == self.sole_admin_auth_user_id
                    and (resulting_role != "admin" or not resulting_active)
                ):
                    raise LifecycleError(
                        409,
                        "sole_admin_protected",
                        "The configured sole administrator cannot be demoted or deactivated.",
                        {},
                    )
                updated = scope.users.update_if_version(
                    user_id,
                    expected_version,
                    changes,
                    scope.db_decision_time(),
                    actor_user_id=actor.user_id,
                )
                action: AuditAction
                if current.is_active and not updated.is_active:
                    action = "user.deactivated"
                elif not current.is_active and updated.is_active:
                    action = "user.reactivated"
                elif current.role != updated.role:
                    action = "user.role_changed"
                else:
                    action = "user.updated"
                append_event(
                    scope,
                    action=action,
                    outcome="success",
                    actor=actor,
                    entity_id=user_id,
                    request_id=request_id,
                    detail={"version": updated.version},
                )
                scope.commit()
                return updated
        except LifecycleError as exc:
            if exc.code in {
                "forbidden",
                "version_conflict",
                "last_admin",
                "sole_admin_required",
                "sole_admin_protected",
            }:
                best_effort_denial(
                    self.factory,
                    action="authz.forbidden",
                    actor=actor,
                    entity_id=user_id,
                    request_id=request_id,
                    detail={"reason": exc.code},
                )
            raise
        except VersionConflict as exc:
            best_effort_denial(
                self.factory,
                action="authz.forbidden",
                actor=actor,
                entity_id=user_id,
                request_id=request_id,
                detail={"reason": "version_conflict"},
            )
            raise LifecycleError(
                409,
                "version_conflict",
                "The user changed before this request could be applied.",
                {"expected_version": expected_version, "current_version": exc.current_version},
            ) from None
        except RecordNotFound:
            raise LifecycleError(404, "not_found", "User was not found.", {}) from None
        except StorageUnavailable:
            raise LifecycleError(
                503, "database_unavailable", "Database is unavailable.", {}
            ) from None

    def _require_current_admin(self, scope, actor, request_id, target_uid) -> None:
        current = scope.users.get(actor.user_id)
        if current is None or current.role != "admin" or not current.is_active:
            raise LifecycleError(403, "forbidden", "This action is not permitted.", {})

    def _link_failure(self, actor, request_id, entity_id, reason: str, outcome: str) -> None:
        try:
            with self.factory.write() as scope:
                append_event(
                    scope,
                    action="user.link_failed",
                    outcome=outcome,
                    actor=actor,
                    entity_id=entity_id,
                    request_id=request_id,
                    detail={"reason": reason},
                )
                scope.commit()
        except Exception:
            logger.warning(
                "Best-effort provider failure audit failed",
                extra={"event_code": "account_lifecycle.link_failure_audit_failed"},
            )
            return


def encode_cursor(created_at: datetime, user_id: UUID) -> str:
    payload = json.dumps(
        [created_at.astimezone(UTC).isoformat(timespec="microseconds"), str(user_id)],
        separators=(",", ":"),
    ).encode("utf-8")
    return base64.urlsafe_b64encode(payload).rstrip(b"=").decode("ascii")


def decode_cursor(cursor: str) -> tuple[datetime, UUID]:
    try:
        decoded = base64.b64decode(cursor + "=" * (-len(cursor) % 4), altchars=b"-_", validate=True)
        data = json.loads(decoded)
        if (
            not isinstance(data, list)
            or len(data) != 2
            or not all(isinstance(item, str) for item in data)
        ):
            raise ValueError
        created_at = datetime.fromisoformat(data[0].replace("Z", "+00:00"))
        if created_at.utcoffset() is None or created_at.utcoffset().total_seconds() != 0:
            raise ValueError
        return created_at.astimezone(UTC), UUID(data[1])
    except (ValueError, TypeError, json.JSONDecodeError, binascii.Error):
        raise ValueError("Invalid pagination cursor.") from None


def _normalize_email(email: str) -> str:
    return email.strip().casefold()


def _normalize_name(name: str) -> str:
    return unicodedata.normalize("NFC", name.strip())


def _validated_normalized_name(name: str) -> str:
    normalized_name = _normalize_name(name)
    if not 1 <= len(normalized_name) <= 120:
        raise LifecycleError(
            422,
            "validation_error",
            "Request validation failed.",
            {
                "errors": [
                    {
                        "type": "value_error",
                        "loc": ["body", "display_name"],
                        "msg": "Display name must be 1 to 120 characters after normalization.",
                    }
                ]
            },
        )
    return normalized_name


def _verification_failure(lookup: ProviderLookup, expected_email: str) -> str | None:
    if lookup.outcome in {"unavailable", "inconclusive"}:
        return "provider_unavailable"
    if lookup.outcome != "verified" or lookup.identity is None:
        return "not_found"
    identity = lookup.identity
    if identity.deleted:
        return "not_found"
    if _normalize_email(identity.email_normalized) != _normalize_email(expected_email):
        return "email_mismatch"
    if not identity.email_confirmed:
        return "email_unconfirmed"
    if identity.banned:
        return "banned"
    if identity.anonymous:
        return "anonymous"
    return None
