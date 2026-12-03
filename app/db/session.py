"""Synchronous SQLAlchemy session factory and Unit of Work."""

from __future__ import annotations

from types import TracebackType

from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Build a synchronous SQLAlchemy 2.0 sessionmaker."""
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class UnitOfWork:
    """Transaction boundary owned by services."""

    def __init__(self, session_factory: sessionmaker[Session], *, read_only: bool = False) -> None:
        self._session_factory = session_factory
        self._read_only = read_only
        self._session: Session | None = None

    @property
    def session(self) -> Session:
        if self._session is None:
            raise RuntimeError("UnitOfWork must be entered before accessing .session")
        return self._session

    def __enter__(self) -> UnitOfWork:
        self._session = self._session_factory()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        if self._session is None:
            return
        try:
            if exc_type is not None or self._read_only:
                self._session.rollback()
            else:
                self._session.commit()
        finally:
            self._session.close()
            self._session = None
