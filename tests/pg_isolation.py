"""Isolated disposable PostgreSQL test database lifecycle and pre-connection guards (GV-A01)."""

from __future__ import annotations

import os
import re
import secrets
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import ArgumentError, OperationalError

DEFAULT_TEST_POSTGRES_ADMIN_URL = (
    "postgresql+psycopg://gv_dev:gv_dev_local_only_not_for_prod@127.0.0.1:55432/postgres"
)

LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1", "localhost"})
MAINTENANCE_DATABASES: frozenset[str] = frozenset({"postgres"})

_TEST_DB_NAME_RE = re.compile(r"^gv_test_[0-9]+_[0-9a-f]{12}$")
_TEST_COMMENT_RE = re.compile(r"^gv-test-run:[0-9a-f]{32}$")
_CI_TRUTHY = frozenset({"1", "true", "yes"})


@dataclass(frozen=True)
class DisposablePostgresDatabase:
    """Metadata for a disposable PostgreSQL database owned by the current test run."""

    db_name: str
    token: str
    comment: str
    url: str
    admin_url: str


def _is_supabase_host(host: str) -> bool:
    normalized = host.strip().lower().strip("[]").rstrip(".")
    if not normalized:
        return False
    labels = normalized.split(".")
    if normalized in {"supabase.co", "supabase.com", "pooler.supabase.com"}:
        return True
    if normalized.endswith(".supabase.co") or normalized.endswith(".supabase.com"):
        return True
    return "supabase" in labels


def _normalize_url_identity(raw_url: str) -> tuple[str, str, str, int, str] | None:
    try:
        parsed = make_url(raw_url.strip())
    except ArgumentError:
        return None
    host = (parsed.host or "").strip().lower().strip("[]").rstrip(".")
    port = parsed.port if parsed.port is not None else 5432
    database = (parsed.database or "").strip()
    username = (parsed.username or "").strip()
    return (parsed.drivername.strip().lower(), username, host, port, database)


def resolve_test_postgres_admin_url(env: Mapping[str, str] | None = None) -> str:
    """Resolve GV_TEST_POSTGRES_ADMIN_URL without ever reading GV_DATABASE_URL or .env."""
    source_env = os.environ if env is None else env
    if "GV_TEST_POSTGRES_ADMIN_URL" in source_env:
        raw = source_env["GV_TEST_POSTGRES_ADMIN_URL"].strip()
        if not raw:
            raise pytest.UsageError(
                "Refusing PostgreSQL test setup: GV_TEST_POSTGRES_ADMIN_URL is set but empty."
            )
        return raw

    if source_env.get("CI", "").strip().lower() in _CI_TRUTHY:
        raise pytest.UsageError(
            "Refusing PostgreSQL test setup in CI: GV_TEST_POSTGRES_ADMIN_URL must be set "
            "explicitly to a disposable maintenance database."
        )

    return DEFAULT_TEST_POSTGRES_ADMIN_URL


def validate_test_postgres_admin_url(
    admin_url: str | None,
    env: Mapping[str, str] | None = None,
) -> URL:
    """Validate the test PostgreSQL admin URL before any connection attempt is made."""
    if admin_url is None or not admin_url.strip():
        raise pytest.UsageError(
            "Refusing PostgreSQL test setup: GV_TEST_POSTGRES_ADMIN_URL is missing or empty."
        )

    raw_admin = admin_url.strip()
    try:
        parsed = make_url(raw_admin)
    except ArgumentError as exc:
        raise pytest.UsageError(
            "Refusing PostgreSQL test setup: GV_TEST_POSTGRES_ADMIN_URL is not a valid URL."
        ) from exc

    if parsed.drivername != "postgresql+psycopg":
        raise pytest.UsageError(
            "Refusing PostgreSQL test setup: driver must be 'postgresql+psycopg', "
            f"got '{parsed.drivername}'."
        )

    raw_host = (parsed.host or "").strip()
    host_lower = raw_host.lower().strip("[]").rstrip(".")
    if not host_lower:
        raise pytest.UsageError(
            "Refusing PostgreSQL test setup: GV_TEST_POSTGRES_ADMIN_URL must specify a host."
        )

    if _is_supabase_host(host_lower):
        raise pytest.UsageError(
            "Refusing PostgreSQL test setup: Supabase hosts are strictly forbidden for tests."
        )

    source_env = os.environ if env is None else env
    allowlist_raw = source_env.get("GV_TEST_POSTGRES_ALLOWED_HOSTS", "")
    allowed_hosts = {
        item.strip().lower().strip("[]").rstrip(".")
        for item in allowlist_raw.split(",")
        if item.strip()
    }
    if host_lower not in LOOPBACK_HOSTS and host_lower not in allowed_hosts:
        raise pytest.UsageError(
            "Refusing PostgreSQL test setup: host must be loopback (127.0.0.1, ::1, localhost) "
            "or explicitly listed in GV_TEST_POSTGRES_ALLOWED_HOSTS."
        )

    admin_identity = _normalize_url_identity(raw_admin)
    for app_var in ("GV_DATABASE_URL", "GV_DATABASE_MIGRATION_URL"):
        app_raw = source_env.get(app_var, "").strip()
        if not app_raw:
            continue
        if app_raw == raw_admin or (
            admin_identity is not None and _normalize_url_identity(app_raw) == admin_identity
        ):
            raise pytest.UsageError(
                f"Refusing PostgreSQL test setup: GV_TEST_POSTGRES_ADMIN_URL must not equal "
                f"{app_var}."
            )

    db_name = (parsed.database or "").strip()
    if db_name not in MAINTENANCE_DATABASES:
        raise pytest.UsageError(
            "Refusing PostgreSQL test setup: GV_TEST_POSTGRES_ADMIN_URL must target a "
            f"maintenance database ({sorted(MAINTENANCE_DATABASES)}), got '{db_name}'."
        )

    return parsed


def _read_database_comment(admin_engine, db_name: str) -> str | None:  # type: ignore[no-untyped-def]
    with admin_engine.connect() as conn:
        return conn.execute(
            text(
                "SELECT pg_catalog.shobj_description(oid, 'pg_database') "
                "FROM pg_catalog.pg_database WHERE datname = :db_name"
            ),
            {"db_name": db_name},
        ).scalar_one_or_none()


@contextmanager
def disposable_postgres_database(
    admin_url: str | None = None,
    env: Mapping[str, str] | None = None,
) -> Iterator[DisposablePostgresDatabase]:
    """Create a per-run disposable PostgreSQL database and drop only it on teardown."""
    effective_admin_url = (
        resolve_test_postgres_admin_url(env=env) if admin_url is None else admin_url
    )
    parsed_admin = validate_test_postgres_admin_url(effective_admin_url, env=env)

    db_name = f"gv_test_{os.getpid()}_{secrets.token_hex(6)}"
    token = secrets.token_hex(16)
    comment = f"gv-test-run:{token}"

    if not _TEST_DB_NAME_RE.match(db_name) or not _TEST_COMMENT_RE.match(comment):
        raise RuntimeError("Generated disposable PostgreSQL test identifier failed safety check.")

    admin_engine = create_engine(
        effective_admin_url,
        isolation_level="AUTOCOMMIT",
        pool_pre_ping=True,
    )
    created = False
    try:
        try:
            with admin_engine.connect() as conn:
                conn.execute(text(f'CREATE DATABASE "{db_name}"'))
                created = True
                conn.execute(text(f"COMMENT ON DATABASE \"{db_name}\" IS '{comment}'"))
        except OperationalError as exc:
            raise RuntimeError(
                "PostgreSQL test server is unreachable. Start local Docker PostgreSQL with "
                "`docker compose up -d`, configure GV_TEST_POSTGRES_ADMIN_URL, or deselect "
                'PostgreSQL tests with `pytest -m "not postgres"`.'
            ) from exc

        target_url = parsed_admin.set(database=db_name).render_as_string(hide_password=False)
        db_info = DisposablePostgresDatabase(
            db_name=db_name,
            token=token,
            comment=comment,
            url=target_url,
            admin_url=effective_admin_url,
        )
        yield db_info
    finally:
        if created:
            try:
                observed_comment = _read_database_comment(admin_engine, db_name)
                if observed_comment != comment:
                    raise RuntimeError(
                        f"Refusing to drop PostgreSQL database '{db_name}': ownership comment "
                        f"mismatch (expected '{comment}', got {observed_comment!r})."
                    )
                with admin_engine.connect() as conn:
                    conn.execute(text(f'DROP DATABASE "{db_name}" WITH (FORCE)'))
            finally:
                admin_engine.dispose()
        else:
            admin_engine.dispose()


def reset_owned_test_database_alembic(db: DisposablePostgresDatabase) -> None:
    """Drop alembic_version only on the disposable database owned by this run."""
    if not _TEST_DB_NAME_RE.match(db.db_name) or not _TEST_COMMENT_RE.match(db.comment):
        raise RuntimeError(f"Refusing to reset non-disposable database '{db.db_name}'.")

    admin_engine = create_engine(db.admin_url, pool_pre_ping=True)
    try:
        observed_comment = _read_database_comment(admin_engine, db.db_name)
    finally:
        admin_engine.dispose()

    if observed_comment != db.comment:
        raise RuntimeError(
            f"Refusing to reset database '{db.db_name}': ownership comment mismatch."
        )

    target_engine = create_engine(db.url, pool_pre_ping=True)
    try:
        with target_engine.begin() as conn:
            conn.execute(text("DROP TABLE IF EXISTS alembic_version"))
    finally:
        target_engine.dispose()
