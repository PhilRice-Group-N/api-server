"""SQLAlchemy 2.0 engine factory for SQLite (WAL) and PostgreSQL (psycopg 3)."""

from __future__ import annotations

import ipaddress
import sqlite3
from pathlib import Path
from typing import Any

from psycopg import ProgrammingError
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from sqlalchemy import Engine, create_engine, event
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import ArgumentError

MIN_SQLITE_VERSION = (3, 35, 0)
SQLITE_BUSY_TIMEOUT_MS = 5000
SUPPORTED_DRIVERNAMES: frozenset[str] = frozenset({"sqlite", "postgresql+psycopg"})
_FORBIDDEN_HOST_CHARS: frozenset[str] = frozenset("@[]/\\# \t\r\n")

# These enumerated modes match libpq's connection-time checks. Other recognized options still
# pass through to libpq, including those whose validation depends on the build or connection.
_POSTGRES_OPTION_MODES = {
    "channel_binding": ("disable", "prefer", "require"),
    "gssencmode": ("disable", "prefer", "require"),
    "load_balance_hosts": ("disable", "random"),
    "sslcertmode": ("disable", "allow", "require"),
    "sslmode": ("disable", "allow", "prefer", "require", "verify-ca", "verify-full"),
    "sslnegotiation": ("postgres", "direct"),
    "target_session_attrs": (
        "any",
        "read-write",
        "read-only",
        "primary",
        "standby",
        "prefer-standby",
    ),
}


class DatabaseUrlError(ValueError):
    """Malformed or unsupported database URL. The message never contains URL content."""


def _authority_part(raw_url: str) -> str:
    _, sep, rest = raw_url.partition("://")
    if not sep:
        return ""
    for delim in ("/", "?"):
        rest = rest.split(delim, 1)[0]
    return rest


def _is_valid_ipv6_literal(host_text: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(host_text.split("%", 1)[0])
    except ValueError:
        return False
    return ip_obj.version == 6


def _validate_postgres_parameters(url: URL) -> None:
    try:
        args, params = url.get_dialect()().create_connect_args(url)
        # Psycopg consumes these options before forwarding the rest to libpq.
        for name in ("autocommit", "prepare_threshold", "context", "row_factory", "cursor_factory"):
            params.pop(name, None)
        # Validate names and syntax first, then inspect the merged values, including conninfo.
        options = conninfo_to_dict(make_conninfo(*args, **params))
    except (ProgrammingError, ArgumentError, ValueError, TypeError):
        options = None

    if options is None or any(
        name in options and options[name] not in supported_values
        for name, supported_values in _POSTGRES_OPTION_MODES.items()
    ):
        raise DatabaseUrlError("database URL options are invalid")


def parse_database_url(database_url: str) -> URL:
    """Parse and validate a supported database URL without exposing URL fragments."""
    if not isinstance(database_url, str) or any(ch in database_url for ch in ("\r", "\n", "\x00")):
        raise DatabaseUrlError("database URL is malformed")

    parsed: URL | None
    try:
        parsed = make_url(database_url)
    except Exception:  # any parser error may echo URL fragments (GV-A04)
        parsed = None
    if parsed is None:
        raise DatabaseUrlError("database URL is malformed")

    if parsed.drivername not in SUPPORTED_DRIVERNAMES:
        raise DatabaseUrlError("database URL uses an unsupported driver")

    if parsed.drivername == "sqlite":
        if any(
            part is not None
            for part in (parsed.username, parsed.password, parsed.host, parsed.port)
        ):
            raise DatabaseUrlError("database URL is malformed")
        return parsed

    authority = _authority_part(database_url)
    _, _, hostport = authority.rpartition("@")
    if "[" in hostport or "]" in hostport:
        if not hostport.startswith("[") or "]" not in hostport:
            raise DatabaseUrlError("database URL is malformed")
        ipv6_body, _, after_bracket = hostport[1:].partition("]")
        if after_bracket and not (after_bracket.startswith(":") and after_bracket[1:].isdigit()):
            raise DatabaseUrlError("database URL is malformed")
        if not _is_valid_ipv6_literal(ipv6_body):
            raise DatabaseUrlError("database URL is malformed")

    if parsed.host:
        if any(ch in _FORBIDDEN_HOST_CHARS or ord(ch) < 32 or ord(ch) == 127 for ch in parsed.host):
            raise DatabaseUrlError("database URL is malformed")
        if ":" in parsed.host and not _is_valid_ipv6_literal(parsed.host):
            raise DatabaseUrlError("database URL is malformed")

    if parsed.port is not None and not 1 <= parsed.port <= 65535:
        raise DatabaseUrlError("database URL is malformed")

    _validate_postgres_parameters(parsed)
    return parsed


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


def create_db_engine(database_url: str, *, connect_args: dict[str, Any] | None = None) -> Engine:
    """Create a synchronous SQLAlchemy 2.0 Engine for SQLite or PostgreSQL (psycopg 3)."""
    parsed = parse_database_url(database_url)
    engine: Engine | None
    if parsed.drivername == "sqlite":
        try:
            engine = create_engine(
                parsed,
                connect_args={"check_same_thread": False},
                future=True,
            )
        except (ArgumentError, ValueError, TypeError):
            engine = None
        if engine is None:
            raise DatabaseUrlError("database URL options are invalid")

        if parsed.database and parsed.database != ":memory:":
            Path(parsed.database).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)

        event.listen(engine, "connect", configure_sqlite_connection)
        event.listen(engine, "begin", _on_sqlite_begin)
        return engine.execution_options(schema_translate_map={"gv": None})

    try:
        engine = create_engine(
            parsed,
            pool_pre_ping=True,
            connect_args={"connect_timeout": 3, **(connect_args or {})},
            future=True,
        )
    except (ArgumentError, ValueError, TypeError):
        engine = None
    if engine is None:
        raise DatabaseUrlError("database URL options are invalid")
    return engine
