"""Database transaction scopes for the M1 identity ports in plan 024."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from types import TracebackType

from sqlalchemy import Connection, Engine, text
from sqlalchemy.engine import Transaction
from sqlalchemy.exc import DBAPIError, OperationalError, TimeoutError

from app.domain.identity_contract import AuditRepository, StorageUnavailable, UserRepository
from app.repositories.identity import SqlAuditRepository, SqlUserRepository

# The same key serializes every users mutation in the application database.
_ADMIN_GUARD_KEY = 0x47565F41444D494E


def _is_unavailable(exc: BaseException | None) -> bool:
    return isinstance(exc, (OperationalError, TimeoutError)) or (
        isinstance(exc, DBAPIError) and exc.connection_invalidated
    )


class DatabaseUnitOfWork:
    def __init__(self, engine: Engine, *, writable: bool) -> None:
        self._engine = engine
        self._writable = writable
        self._connection: Connection | None = None
        self._transaction: Transaction | None = None
        self._guard_held = False
        self._users_read = False
        self._savepoint_depth = 0
        self.users: UserRepository = SqlUserRepository(self._read_users, self._write_users)
        self.audit: AuditRepository = SqlAuditRepository(self._write_connection)

    def __enter__(self) -> DatabaseUnitOfWork:
        if self._connection is not None:
            raise RuntimeError("The unit of work is already open.")
        try:
            conn = self._engine.connect()
            try:
                if self._writable and conn.dialect.name == "postgresql":
                    conn.execution_options(isolation_level="READ COMMITTED")
                transaction = conn.begin()
                if not self._writable and conn.dialect.name == "postgresql":
                    conn.exec_driver_sql("SET TRANSACTION READ ONLY")
            except BaseException:
                conn.close()
                raise
        except (DBAPIError, TimeoutError) as exc:
            if _is_unavailable(exc):
                raise StorageUnavailable from None
            raise
        self._connection = conn
        self._transaction = transaction
        self._guard_held = False
        self._users_read = False
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
        /,
    ) -> None:
        try:
            self.rollback()
        finally:
            if self._connection is not None:
                self._connection.close()
                self._connection = None
                self._transaction = None
        if _is_unavailable(exc):
            raise StorageUnavailable from None

    def _active_connection(self) -> Connection:
        if self._connection is None or self._transaction is None or not self._transaction.is_active:
            raise RuntimeError("An active identity transaction is required.")
        return self._connection

    def _read_users(self) -> Connection:
        conn = self._active_connection()
        self._users_read = True
        return conn

    def _write_connection(self) -> Connection:
        if not self._writable:
            raise RuntimeError("A write scope is required.")
        return self._active_connection()

    def _write_users(self) -> Connection:
        conn = self._write_connection()
        if not self._guard_held:
            raise RuntimeError("Acquire the admin guard before writing users.")
        return conn

    def acquire_admin_guard(self) -> None:
        conn = self._write_connection()
        if self._guard_held:
            return
        if self._users_read:
            raise RuntimeError("Acquire the admin guard before reading users.")
        if self._savepoint_depth:
            # PostgreSQL releases locks acquired within a rolled-back savepoint.
            raise RuntimeError("Acquire the admin guard before opening a savepoint.")
        if conn.dialect.name == "postgresql":
            conn.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _ADMIN_GUARD_KEY})
        # The SQLite engine starts every transaction with BEGIN IMMEDIATE.
        self._guard_held = True

    @contextmanager
    def savepoint(self) -> Iterator[None]:
        with self._write_connection().begin_nested():
            self._savepoint_depth += 1
            try:
                yield
            finally:
                self._savepoint_depth -= 1

    def db_decision_time(self) -> datetime:
        conn = self._active_connection()
        if conn.dialect.name == "postgresql":
            return conn.exec_driver_sql("SELECT clock_timestamp()").scalar_one().astimezone(UTC)
        value = conn.exec_driver_sql(
            "SELECT strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now')"
        ).scalar_one()
        return datetime.fromisoformat(value)

    def commit(self) -> None:
        self._write_connection()
        try:
            self._transaction.commit()
        except (DBAPIError, TimeoutError) as exc:
            if _is_unavailable(exc):
                raise StorageUnavailable from None
            raise

    def rollback(self) -> None:
        if self._transaction is not None and self._transaction.is_active:
            self._transaction.rollback()


class DatabaseUnitOfWorkFactory:
    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def read(self) -> DatabaseUnitOfWork:
        return DatabaseUnitOfWork(self._engine, writable=False)

    def write(self) -> DatabaseUnitOfWork:
        return DatabaseUnitOfWork(self._engine, writable=True)
