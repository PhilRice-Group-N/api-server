"""In-memory identity scopes with staged writes, savepoints, and an admin guard."""

from __future__ import annotations

from collections.abc import Callable, Collection, Iterator
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime
from threading import Lock
from types import TracebackType
from uuid import UUID

from app.domain.identity_contract import (
    AuditEventRecord,
    AuditRepository,
    Page,
    PageQuery,
    RecordNotFound,
    UniquenessConflict,
    UserChanges,
    UserRecord,
    UserRepository,
    VersionConflict,
)


class FakeIdentityStorage:
    """Own committed rows and open fresh reader or writer scopes."""

    def __init__(self, clock: Callable[[], datetime] | None = None) -> None:
        self._clock = clock if clock is not None else lambda: datetime.now(UTC)
        self._lock = Lock()
        self._admin_guard = Lock()
        self._users: dict[UUID, UserRecord] = {}
        self._audit: dict[UUID, AuditEventRecord] = {}

    @property
    def audit_events(self) -> tuple[AuditEventRecord, ...]:
        with self._lock:
            return tuple(_copy_audit(event) for event in self._audit.values())

    def read(self) -> FakeUnitOfWork:
        return FakeUnitOfWork(self, writable=False)

    def write(self) -> FakeUnitOfWork:
        return FakeUnitOfWork(self, writable=True)


def _copy_audit(event: AuditEventRecord) -> AuditEventRecord:
    detail = deepcopy(dict(event.detail)) if event.detail is not None else None
    return replace(event, detail=detail)


class FakeUnitOfWork:
    def __init__(self, storage: FakeIdentityStorage, *, writable: bool) -> None:
        self._storage = storage
        self._writable = writable
        self._active = False
        self._guard_held = False
        self._users_read = False
        self._savepoint_depth = 0
        self._users: dict[UUID, UserRecord] = {}
        self._audit: dict[UUID, AuditEventRecord] = {}
        self.users: UserRepository = FakeUserRepository(self)
        self.audit: AuditRepository = FakeAuditRepository(self)

    def __enter__(self) -> FakeUnitOfWork:
        if self._active:
            raise RuntimeError("The unit of work is already open.")
        self._active = True
        self._users_read = False
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
        /,
    ) -> None:
        self.rollback()

    def _require_active(self) -> None:
        if not self._active:
            raise RuntimeError("An active identity transaction is required.")

    def _require_write(self) -> None:
        self._require_active()
        if not self._writable:
            raise RuntimeError("A write scope is required.")

    def acquire_admin_guard(self) -> None:
        self._require_write()
        if self._guard_held:
            return
        if self._users_read:
            raise RuntimeError("Acquire the admin guard before reading users.")
        if self._savepoint_depth:
            raise RuntimeError("Acquire the admin guard before opening a savepoint.")
        self._storage._admin_guard.acquire()
        self._guard_held = True

    @contextmanager
    def savepoint(self) -> Iterator[None]:
        self._require_write()
        users = self._users.copy()
        audit = self._audit.copy()
        self._savepoint_depth += 1
        try:
            yield
        except BaseException:
            self._users = users
            self._audit = audit
            raise
        finally:
            self._savepoint_depth -= 1

    def db_decision_time(self) -> datetime:
        self._require_active()
        return self._storage._clock()

    def commit(self) -> None:
        self._require_write()
        with self._storage._lock:
            if self._audit.keys() & self._storage._audit.keys():
                raise ValueError("The audit event ID already exists.")
            self._storage._users.update(self._users)
            self._storage._audit.update(self._audit)
        self.rollback()

    def rollback(self) -> None:
        self._users.clear()
        self._audit.clear()
        self._active = False
        if self._guard_held:
            self._storage._admin_guard.release()
            self._guard_held = False

    def _read_users(self) -> dict[UUID, UserRecord]:
        self._require_active()
        self._users_read = True
        with self._storage._lock:
            return self._storage._users | self._users

    def _require_user_write(self) -> None:
        self._require_write()
        if not self._guard_held:
            raise RuntimeError("Acquire the admin guard before writing users.")


class FakeUserRepository:
    def __init__(self, scope: FakeUnitOfWork) -> None:
        self._scope = scope

    def get(self, user_id: UUID) -> UserRecord | None:
        return self._scope._read_users().get(user_id)

    def by_auth_uid(self, auth_user_id: UUID) -> UserRecord | None:
        return next(
            (
                user
                for user in self._scope._read_users().values()
                if user.auth_user_id == auth_user_id
            ),
            None,
        )

    def page(self, query: PageQuery) -> Page:
        ordered = sorted(
            self._scope._read_users().values(), key=lambda row: (row.created_at, row.id)
        )
        matching = [
            user
            for user in ordered
            if (query.role is None or user.role == query.role)
            and (query.is_active is None or user.is_active == query.is_active)
            and (query.after is None or (user.created_at, user.id) > query.after)
        ]
        records = tuple(matching[: query.limit])
        next_after = None
        if len(matching) > query.limit and records:
            next_after = records[-1].created_at, records[-1].id
        return Page(records, next_after)

    def active_admin_versions(self) -> dict[UUID, int]:
        return {
            user.id: user.version
            for user in self._scope._read_users().values()
            if user.role == "admin" and user.is_active
        }

    def bootstrap_exists(self) -> bool:
        return any(user.bootstrap_slot == 1 for user in self._scope._read_users().values())

    def linked_auth_uids(self, uids: Collection[UUID]) -> set[UUID]:
        wanted = set(uids)
        return {
            user.auth_user_id
            for user in self._scope._read_users().values()
            if user.auth_user_id in wanted
        }

    def insert(self, record: UserRecord) -> None:
        self._scope._require_user_write()
        users = self._scope._read_users()
        if record.auth_user_id in {user.auth_user_id for user in users.values()}:
            raise UniquenessConflict("auth_user_id")
        if record.bootstrap_slot == 1 and any(user.bootstrap_slot == 1 for user in users.values()):
            raise UniquenessConflict("bootstrap_slot")
        if record.id in users:
            raise ValueError("The user ID already exists.")
        self._scope._users[record.id] = record

    def update_if_version(
        self,
        user_id: UUID,
        expected_version: int,
        changes: UserChanges,
        now: datetime,
        *,
        actor_user_id: UUID | None,
    ) -> UserRecord:
        self._scope._require_user_write()
        row = self.get(user_id)
        if row is None:
            raise RecordNotFound
        if row.version != expected_version:
            raise VersionConflict(row.version)

        updates = {
            name: value
            for name in ("display_name", "role", "is_active")
            if (value := getattr(changes, name)) is not None
        }
        if changes.is_active is not None:
            updates["deactivated_at"] = None if changes.is_active else now
            updates["deactivated_by_user_id"] = None if changes.is_active else actor_user_id
        record = replace(row, **updates, updated_at=now, version=row.version + 1)
        self._scope._users[user_id] = record
        return record


class FakeAuditRepository:
    def __init__(self, scope: FakeUnitOfWork) -> None:
        self._scope = scope

    def append(self, event: AuditEventRecord) -> None:
        self._scope._require_write()
        if (event.entity_type is None) != (event.entity_id is None):
            raise ValueError("ck_audit_entity: entity_type and entity_id must be null together.")
        with self._scope._storage._lock:
            if event.id in self._scope._audit or event.id in self._scope._storage._audit:
                raise ValueError("The audit event ID already exists.")
        self._scope._audit[event.id] = _copy_audit(event)
