"""SQLAlchemy 2.0 engine factory for SQLite (WAL) and PostgreSQL (psycopg 3)."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.engine import make_url

MIN_SQLITE_VERSION = (3, 35, 0)
SQLITE_BUSY_TIMEOUT_MS = 5000


def is_sqlite_url(database_url: str) -> bool:
    """Return True when the SQLAlchemy URL targets SQLite."""
    return database_url.startswith("sqlite:")


def configure_sqlite_connection(dbapi_connection: Any, _connection_record: Any = None) -> None:
    """Apply mandatory GrainVision SQLite pragmas and explicit transaction control."""
    if sqlite3.sqlite_version_info < MIN_SQLITE_VERSION:
        raise RuntimeError(
            f"SQLite >= {'.'.join(map(str, MIN_SQLITE_VERSION))} is required; "
            f"found {sqlite3.sqlite_version}"
        )

    # Disable sqlite3 implicit transaction management so SQLAlchemy controls BEGIN IMMEDIATE.
    dbapi_connection.isolation_level = None

    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute(f"PRAGMA busy_timeout={SQLITE_BUSY_TIMEOUT_MS}")
        cursor.execute("PRAGMA synchronous=FULL")
        cursor.execute("PRAGMA recursive_triggers=ON")
    finally:
        cursor.close()


def _on_sqlite_begin(conn: Any) -> None:
    conn.exec_driver_sql("BEGIN IMMEDIATE")


def create_db_engine(database_url: str) -> Engine:
    """Create a synchronous SQLAlchemy 2.0 Engine for SQLite or PostgreSQL (psycopg 3)."""
    if is_sqlite_url(database_url):
        parsed = make_url(database_url)
        if parsed.database and parsed.database != ":memory:":
            Path(parsed.database).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)

        engine = create_engine(
            database_url,
            connect_args={"check_same_thread": False},
            future=True,
        )
        event.listen(engine, "connect", configure_sqlite_connection)
        event.listen(engine, "begin", _on_sqlite_begin)
        return engine

    return create_engine(
        database_url,
        pool_pre_ping=True,
        connect_args={"connect_timeout": 3},
        future=True,
    )
