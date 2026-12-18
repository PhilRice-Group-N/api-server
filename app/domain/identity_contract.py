"""Shared types and storage ports for M1 Package L identity."""

from __future__ import annotations

from collections.abc import Collection
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Literal, Mapping, Protocol  # noqa: UP035 - the shared stub uses typing
from uuid import UUID

Role = Literal["admin", "researcher", "operator", "evaluator"]
"""Application roles from 022 §7.1."""

CreationSource = Literal["bootstrap", "admin", "recovery"]
"""User creation provenance from 022 §7.1."""

ActorType = Literal["user", "device", "system"]
"""Audit actor kinds from 022 §7.2."""

AuditOutcome = Literal["success", "denied", "error"]
"""Audit outcomes from 022 §7.2."""

AuditAction = Literal[
    "user.created",
    "user.updated",
    "user.role_changed",
    "user.deactivated",
    "user.reactivated",
    "user.link_failed",
    "system.bootstrap_admin",
    "system.admin_recovered",
    "system.admin_deactivated_by_recovery",
    "auth.account_not_provisioned",
    "auth.account_inactive",
    "authz.forbidden",
    "device.registered",
    "device.retired",
    "device.credential_issued",
    "device.credential_revoked",
    "device.auth_failed",
]
"""Common and Package L actions from 022 §7.2, plus BE-M4-01 device lifecycle actions."""

ProviderOutcome = Literal["verified", "absent", "rejected", "inconclusive", "unavailable"]
"""Provider lookup outcomes from 024's Neutral records and failures."""

TokenFailureReason = Literal["missing", "malformed", "expired", "invalid", "keys_unavailable"]
"""Token verification failure reasons from 022 §10 and 024's Neutral records and failures."""


def _require_utc(value: datetime) -> None:
    if value.utcoffset() != timedelta(0):
        raise ValueError("Expected an aware UTC datetime.")


@dataclass(frozen=True, slots=True)
class UserRecord:
    """Detached user and provenance data from 022 §7.1."""

    id: UUID
    auth_user_id: UUID
    display_name: str
    role: Role
    is_active: bool
    creation_source: CreationSource
    bootstrap_slot: int | None
    created_by_user_id: UUID | None
    created_at: datetime
    updated_at: datetime
    deactivated_at: datetime | None
    deactivated_by_user_id: UUID | None
    version: int

    def __post_init__(self) -> None:
        _require_utc(self.created_at)
        _require_utc(self.updated_at)
        if self.deactivated_at is not None:
            _require_utc(self.deactivated_at)


@dataclass(frozen=True, slots=True)
class UserChanges:
    """Editable user fields from 022 §9.1, with None meaning unchanged."""

    display_name: str | None = None
    role: Role | None = None
    is_active: bool | None = None


@dataclass(frozen=True, slots=True)
class PageQuery:
    """User list cursor, limit and filters from 022 §11.7."""

    limit: int
    after: tuple[datetime, UUID] | None = None
    role: Role | None = None
    is_active: bool | None = None

    def __post_init__(self) -> None:
        if self.after is not None:
            _require_utc(self.after[0])


@dataclass(frozen=True, slots=True)
class Page:
    """Detached users ordered by creation time and ID with the next cursor per 022 §11.7."""

    items: tuple[UserRecord, ...]
    next_after: tuple[datetime, UUID] | None

    def __post_init__(self) -> None:
        if self.next_after is not None:
            _require_utc(self.next_after[0])


@dataclass(frozen=True, slots=True)
class VerifiedToken:
    """Verified token claims from 022 §10 and 024's Neutral records and failures."""

    subject: UUID
    session_id: str
    expires_at: datetime

    def __post_init__(self) -> None:
        _require_utc(self.expires_at)


@dataclass(frozen=True, slots=True)
class Principal:
    """Fresh local authorization data from 024's Neutral records and failures."""

    user_id: UUID
    role: Role
    display_name: str
    auth_user_id: UUID | None = None


@dataclass(frozen=True, slots=True)
class DevicePrincipal:
    device_id: UUID
    credential_id: UUID


@dataclass(frozen=True, slots=True)
class AuditEventRecord:
    """Detached audit data from 022 §7.2 with bounded, allowlisted details."""

    id: UUID
    occurred_at: datetime
    actor_type: ActorType
    actor_id: UUID | None
    action: AuditAction
    entity_type: str | None
    entity_id: str | None
    outcome: AuditOutcome
    request_id: str | None
    detail: Mapping[str, object] | None

    def __post_init__(self) -> None:
        _require_utc(self.occurred_at)


@dataclass(frozen=True, slots=True)
class ProviderIdentity:
    """Provider identity attributes for Package L eligibility checks in 022 §8.2."""

    auth_user_id: UUID
    email_normalized: str
    email_confirmed: bool
    banned: bool
    anonymous: bool
    deleted: bool = False
    marker: str | None = None


@dataclass(frozen=True, slots=True)
class ProviderLookup:
    """Provider lookup result from 024's Neutral records and failures."""

    outcome: ProviderOutcome
    identity: ProviderIdentity | None


@dataclass(frozen=True, slots=True)
class ProviderIdentitySummary:
    """Listing fields from 022 §11.10 needed for the pending-account membership test."""

    auth_user_id: UUID
    email: str
    provider: str
    created_at: datetime
    email_confirmed: bool
    banned: bool
    anonymous: bool
    deleted: bool

    def __post_init__(self) -> None:
        _require_utc(self.created_at)


@dataclass(frozen=True, slots=True)
class ProviderUserPage:
    """One read-only provider listing page, or a typed unavailable outcome (022 §11.10)."""

    outcome: Literal["listed", "unavailable"]
    identities: tuple[ProviderIdentitySummary, ...] = ()
    has_more: bool = False


class IdentityContractError(Exception):
    """Base class for the typed failures in 024's Neutral records and failures."""


class UniquenessConflict(IdentityContractError):
    """Conflict on a named Package L uniqueness constraint from 022 §7.1."""

    def __init__(self, constraint: Literal["auth_user_id", "bootstrap_slot"]) -> None:
        super().__init__(constraint)
        self.constraint = constraint


class VersionConflict(IdentityContractError):
    """Stale expected version with the observed version from 022 §9.1."""

    def __init__(self, current_version: int) -> None:
        super().__init__(current_version)
        self.current_version = current_version


class RecordNotFound(IdentityContractError):
    """Missing local record as defined in 024's Neutral records and failures."""


class StorageUnavailable(IdentityContractError):
    """Unavailable database as defined in 024's Neutral records and failures."""


class TokenFailure(IdentityContractError):
    """Typed token verification failure from 022 §10 and 024's Neutral records and failures."""

    def __init__(self, reason: TokenFailureReason) -> None:
        super().__init__(reason)
        self.reason = reason


class UserRepository(Protocol):
    """Detached user reads and guarded writes from 024's Transaction and repository ports."""

    def get(self, user_id: UUID) -> UserRecord | None: ...

    def by_auth_uid(self, auth_user_id: UUID) -> UserRecord | None: ...

    def page(self, query: PageQuery) -> Page:
        """List users in stable creation-time and ID order."""
        ...

    def active_admin_versions(self) -> Mapping[UUID, int]: ...

    def bootstrap_exists(self) -> bool: ...

    def linked_auth_uids(self, uids: Collection[UUID]) -> set[UUID]:
        """Return the subset of provider IDs that have a users row, active or inactive."""
        ...

    def insert(self, record: UserRecord) -> None: ...

    def update_if_version(
        self,
        user_id: UUID,
        expected_version: int,
        changes: UserChanges,
        now: datetime,
        *,
        actor_user_id: UUID | None,
    ) -> UserRecord:
        """Update the matching record and atomically increment its version per 022 §9.1.

        When changes.is_active is False, set deactivated_at to now and
        deactivated_by_user_id to actor_user_id. API callers supply Principal.user_id,
        the authenticated caller's application users.id. Obtain it from the server-side
        principal and never from the request body. Authorized system recovery may pass
        None. When changes.is_active is True, clear both deactivation fields.
        """
        ...


class AuditRepository(Protocol):
    """Append audit events within the scope specified by 024's Transaction and repository ports."""

    def append(self, event: AuditEventRecord) -> None:
        """Commit success with the mutation and denial/provider events separately."""
        ...


class UnitOfWork(Protocol):
    """Explicit-commit scope with rollback on uncommitted exit per 024's transaction ports."""

    users: UserRepository
    audit: AuditRepository

    def __enter__(self) -> UnitOfWork: ...

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, traceback: Any, /
    ) -> None: ...

    def acquire_admin_guard(self) -> None:
        """Guard every users write before actor, target, or admin reads and row locks."""
        ...

    def savepoint(self) -> AbstractContextManager[None]:
        """Roll back a classifiable integrity failure to a savepoint before rereading."""
        ...

    def db_decision_time(self) -> datetime: ...

    def commit(self) -> None: ...

    def rollback(self) -> None: ...


class UnitOfWorkFactory(Protocol):
    """Fresh storage scopes from 024's Transaction and repository ports."""

    def read(self) -> UnitOfWork: ...

    def write(self) -> UnitOfWork:
        """Use READ COMMITTED on PostgreSQL or BEGIN IMMEDIATE on SQLite.

        Keep provider calls outside the write scope.
        """
        ...


class AuthAdminPort(Protocol):
    """Provider lookup for Package L from 024's Transaction and repository ports."""

    @property
    def issuer(self) -> str | None:
        """Configured issuer used to bind identity lookups to verified API tokens."""
        ...

    def get_user(self, auth_user_id: UUID) -> ProviderLookup: ...

    def list_users(self, page: int, per_page: int) -> ProviderUserPage:
        """Read-only provider listing (022 §11.10); 1-based page, same key and timeout."""
        ...


class JwksPort(Protocol):
    """Issuer-pinned JWKS retrieval with a bounded timeout per 024's repository ports."""

    def fetch(self) -> Mapping[str, object]: ...


class TokenVerifier(Protocol):
    """Bearer token verification from 024's Transaction and repository ports."""

    def verify(self, authorization: str | None) -> VerifiedToken:
        """Return verified claims or raise TokenFailure."""
        ...


class ActorGate(Protocol):
    """Fresh principal resolution and role enforcement from 024's repository ports."""

    def resolve(self, token: VerifiedToken) -> Principal: ...

    def require(self, principal: Principal, allowed: frozenset[Role]) -> None: ...
