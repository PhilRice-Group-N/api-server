"""SQLAlchemy repositories returning detached M1 identity records."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Collection
from dataclasses import asdict
from datetime import datetime
from uuid import UUID

from sqlalchemy import select, tuple_
from sqlalchemy.engine import Connection, RowMapping
from sqlalchemy.exc import IntegrityError

from app.domain.identity_contract import (
    AuditEventRecord,
    Page,
    PageQuery,
    RecordNotFound,
    UniquenessConflict,
    UserChanges,
    UserRecord,
    VersionConflict,
)
from app.models.identity import AuditEvent, User

_USERS = User.__table__
_AUDIT = AuditEvent.__table__


def _user_record(row: RowMapping | None) -> UserRecord | None:
    return UserRecord(**row) if row is not None else None


def _user_uniqueness_error(exc: IntegrityError) -> UniquenessConflict | None:
    original = exc.orig
    name = getattr(getattr(original, "diag", None), "constraint_name", None)
    if name == "uq_users_auth_user_id":
        return UniquenessConflict("auth_user_id")
    if name == "uq_users_bootstrap_slot":
        return UniquenessConflict("bootstrap_slot")

    if getattr(original, "sqlite_errorcode", None) == sqlite3.SQLITE_CONSTRAINT_UNIQUE:
        if str(original) == "UNIQUE constraint failed: users.auth_user_id":
            return UniquenessConflict("auth_user_id")
        if str(original) == "UNIQUE constraint failed: users.bootstrap_slot":
            return UniquenessConflict("bootstrap_slot")
    return None


class SqlUserRepository:
    def __init__(
        self, read_connection: Callable[[], Connection], write_connection: Callable[[], Connection]
    ) -> None:
        self._read_connection = read_connection
        self._write_connection = write_connection

    def get(self, user_id: UUID) -> UserRecord | None:
        query = select(_USERS).where(_USERS.c.id == user_id)
        return _user_record(self._read_connection().execute(query).mappings().one_or_none())

    def by_auth_uid(self, auth_user_id: UUID) -> UserRecord | None:
        query = select(_USERS).where(_USERS.c.auth_user_id == auth_user_id)
        return _user_record(self._read_connection().execute(query).mappings().one_or_none())

    def page(self, query: PageQuery) -> Page:
        users = _USERS.c
        statement = select(_USERS)
        if query.role is not None:
            statement = statement.where(users.role == query.role)
        if query.is_active is not None:
            statement = statement.where(users.is_active == query.is_active)
        if query.after is not None:
            statement = statement.where(tuple_(users.created_at, users.id) > query.after)
        statement = statement.order_by(users.created_at, users.id).limit(query.limit + 1)
        rows = self._read_connection().execute(statement).mappings().all()
        records = tuple(UserRecord(**row) for row in rows[: query.limit])
        next_after = None
        if len(rows) > query.limit and records:
            next_after = records[-1].created_at, records[-1].id
        return Page(records, next_after)

    def active_admin_versions(self) -> dict[UUID, int]:
        users = _USERS.c
        query = select(users.id, users.version).where(users.role == "admin", users.is_active)
        return {user_id: version for user_id, version in self._read_connection().execute(query)}

    def bootstrap_exists(self) -> bool:
        query = select(select(_USERS.c.id).where(_USERS.c.bootstrap_slot == 1).exists())
        return self._read_connection().execute(query).scalar_one()

    def linked_auth_uids(self, uids: Collection[UUID]) -> set[UUID]:
        if not uids:
            return set()
        query = select(_USERS.c.auth_user_id).where(_USERS.c.auth_user_id.in_(list(uids)))
        return set(self._read_connection().execute(query).scalars())

    def insert(self, record: UserRecord) -> None:
        try:
            self._write_connection().execute(_USERS.insert(), asdict(record))
        except IntegrityError as exc:
            conflict = _user_uniqueness_error(exc)
            if conflict is not None:
                raise conflict from None
            raise

    def update_if_version(
        self,
        user_id: UUID,
        expected_version: int,
        changes: UserChanges,
        now: datetime,
        *,
        actor_user_id: UUID | None,
    ) -> UserRecord:
        users = _USERS.c
        values = {key: value for key, value in asdict(changes).items() if value is not None}
        values.update(updated_at=now, version=users.version + 1)
        if changes.is_active is not None:
            values["deactivated_at"] = None if changes.is_active else now
            values["deactivated_by_user_id"] = None if changes.is_active else actor_user_id

        statement = (
            _USERS.update()
            .where(users.id == user_id, users.version == expected_version)
            .values(values)
            .returning(*users)
        )
        conn = self._write_connection()
        row = conn.execute(statement).mappings().one_or_none()
        if row is not None:
            return UserRecord(**row)
        version = conn.execute(
            select(users.version).where(users.id == user_id)
        ).scalar_one_or_none()
        if version is None:
            raise RecordNotFound
        raise VersionConflict(version)


class SqlAuditRepository:
    def __init__(self, write_connection: Callable[[], Connection]) -> None:
        self._write_connection = write_connection

    def append(self, event: AuditEventRecord) -> None:
        """Persist an event whose details were validated by the calling layer."""
        self._write_connection().execute(
            _AUDIT.insert(),
            {
                "id": event.id,
                "occurred_at": event.occurred_at,
                "actor_type": event.actor_type,
                "actor_id": event.actor_id,
                "action": event.action,
                "entity_type": event.entity_type,
                "entity_id": event.entity_id,
                "outcome": event.outcome,
                "request_id": event.request_id,
                "detail_json": dict(event.detail) if event.detail is not None else None,
            },
        )
