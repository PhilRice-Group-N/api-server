"""Single-transaction capture registry unit of work."""

from __future__ import annotations

from types import TracebackType

from sqlalchemy import Connection, Engine
from sqlalchemy.engine import Transaction
from sqlalchemy.exc import DBAPIError, TimeoutError

from app.db.identity import _is_unavailable
from app.domain.capture_contract import (
    AssetRepository,
    CaptureSessionRepository,
    CultivarRepository,
    DeviceRepository,
    ImagePairRepository,
    SampleRepository,
)
from app.domain.identity_contract import StorageUnavailable
from app.repositories.capture import (
    SqlAssetRepository,
    SqlCaptureSessionRepository,
    SqlCultivarRepository,
    SqlDeviceRepository,
    SqlImagePairRepository,
    SqlSampleRepository,
)


class CaptureUnitOfWork:
    def __init__(self, engine: Engine, *, writable: bool) -> None:
        self._engine = engine
        self._writable = writable
        self._connection: Connection | None = None
        self._transaction: Transaction | None = None
        self.devices: DeviceRepository = SqlDeviceRepository(self._active_connection)
        self.cultivars: CultivarRepository = SqlCultivarRepository(
            self._active_connection, self._write_connection
        )
        self.samples: SampleRepository = SqlSampleRepository(
            self._active_connection, self._write_connection
        )
        self.assets: AssetRepository = SqlAssetRepository(
            self._active_connection, self._write_connection
        )
        self.sessions: CaptureSessionRepository = SqlCaptureSessionRepository(
            self._active_connection, self._write_connection
        )
        self.pairs: ImagePairRepository = SqlImagePairRepository(
            self._active_connection, self._write_connection
        )

    def __enter__(self) -> CaptureUnitOfWork:
        if self._connection is not None:
            raise RuntimeError("The capture unit of work is already open.")
        try:
            connection = self._engine.connect()
            try:
                if self._writable and connection.dialect.name == "postgresql":
                    connection.execution_options(isolation_level="READ COMMITTED")
                transaction = connection.begin()
                if not self._writable and connection.dialect.name == "postgresql":
                    connection.exec_driver_sql("SET TRANSACTION READ ONLY")
            except BaseException:
                connection.close()
                raise
        except (DBAPIError, TimeoutError) as exc:
            if _is_unavailable(exc):
                raise StorageUnavailable from None
            raise
        self._connection = connection
        self._transaction = transaction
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
            raise RuntimeError("An active capture transaction is required.")
        return self._connection

    def _write_connection(self) -> Connection:
        if not self._writable:
            raise RuntimeError("A capture write scope is required.")
        return self._active_connection()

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


class CaptureUnitOfWorkFactory:
    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def read(self) -> CaptureUnitOfWork:
        return CaptureUnitOfWork(self._engine, writable=False)

    def write(self) -> CaptureUnitOfWork:
        return CaptureUnitOfWork(self._engine, writable=True)
