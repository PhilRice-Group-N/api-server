"""Isolated disposable PostgreSQL test database lifecycle and local-only guards (GV-A01).

Safety invariants:
- Only loopback TCP hosts (127.0.0.1, ::1, localhost) resolving exclusively to loopback
  IP addresses are permitted for PostgreSQL tests (no configurable remote host allowlist).
- URL query parameters and libpq connection-routing environment variables fail closed
  before any engine or socket is created.
- Both maintenance and disposable test database URLs are validated with the same policy,
  and live psycopg ConnectionInfo + SELECT current_database() are verified before any DDL.
- Each session creates, marks via COMMENT ON DATABASE, and drops only its own
  gv_test_<pid>_<hex> database after re-verifying the ownership comment.
"""

from __future__ import annotations

import ipaddress
import os
import re
import secrets
import socket
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL, Connection, make_url
from sqlalchemy.exc import ArgumentError, OperationalError

DEFAULT_TEST_POSTGRES_ADMIN_URL = (
    "postgresql+psycopg://gv_dev:gv_dev_local_only_not_for_prod@127.0.0.1:55432/postgres"
)

LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1", "localhost"})
MAINTENANCE_DATABASES: frozenset[str] = frozenset({"postgres"})

# libpq environment variables that can override or redirect the effective connection target
# (host, IP address, port, database, or pg_service.conf lookup) even when URL fields are set.
FORBIDDEN_LIBPQ_ENV_VARS: frozenset[str] = frozenset(
    {
        "PGHOST",
        "PGHOSTADDR",
        "PGPORT",
        "PGDATABASE",
        "PGSERVICE",
        "PGSERVICEFILE",
        "PGSYSCONFDIR",
        "PGOPTIONS",
        "PGTARGETSESSIONATTRS",
    }
)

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


def _normalize_host(host: str | None) -> str:
    return (host or "").strip().lower().strip("[]").rstrip(".")


def _is_supabase_host(host: str) -> bool:
    normalized = _normalize_host(host)
    if not normalized:
        return False
    labels = normalized.split(".")
    if normalized in {"supabase.co", "supabase.com", "pooler.supabase.com"}:
        return True
    if normalized.endswith(".supabase.co") or normalized.endswith(".supabase.com"):
        return True
    return "supabase" in labels


def _canonical_host_for_equality(host: str) -> str:
    normalized = _normalize_host(host)
    if normalized in LOOPBACK_HOSTS:
        return "<loopback>"
    return normalized


def _normalize_url_endpoint(raw_url: str) -> tuple[str, int, str] | None:
    """Extract normalized (host_class, port, database) for target-equality checks."""
    try:
        parsed = make_url(raw_url.strip())
    except ArgumentError:
        return None
    query = parsed.query
    raw_host = str(query.get("hostaddr") or query.get("host") or parsed.host or "")
    host = _canonical_host_for_equality(raw_host)
    raw_port = query.get("port")
    if raw_port is not None:
        try:
            port = int(str(raw_port))
        except ValueError:
            port = parsed.port if parsed.port is not None else 5432
    else:
        port = parsed.port if parsed.port is not None else 5432
    database = str(query.get("dbname") or parsed.database or "").strip()
    return (host, port, database)


def _check_forbidden_libpq_env(source_env: Mapping[str, str]) -> None:
    present = sorted(
        var
        for var in FORBIDDEN_LIBPQ_ENV_VARS
        if var in source_env and source_env[var].strip() != ""
    )
    if present:
        raise pytest.UsageError(
            "Refusing PostgreSQL test setup: libpq connection-override environment variable(s) "
            f"are set ({', '.join(present)}). Unset them before running PostgreSQL tests."
        )


def _verify_hostname_resolves_loopback_only(host: str, port: int) -> None:
    """Ensure a loopback hostname (e.g. localhost) resolves exclusively to loopback IPs."""
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if not ip_obj.is_loopback:
            raise pytest.UsageError(
                f"Refusing PostgreSQL test setup: IP address {host!r} is not loopback."
            )
        return

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise pytest.UsageError(
            f"Refusing PostgreSQL test setup: unable to resolve loopback host {host!r}."
        ) from exc

    if not infos:
        raise pytest.UsageError(
            f"Refusing PostgreSQL test setup: loopback host {host!r} resolved to no addresses."
        )

    for _family, _socktype, _proto, _canonname, sockaddr in infos:
        addr_str = str(sockaddr[0]).split("%", 1)[0]
        try:
            resolved_ip = ipaddress.ip_address(addr_str)
        except ValueError as exc:
            raise pytest.UsageError(
                f"Refusing PostgreSQL test setup: host {host!r} resolved to invalid IP "
                f"{addr_str!r}."
            ) from exc
        if not resolved_ip.is_loopback:
            raise pytest.UsageError(
                f"Refusing PostgreSQL test setup: host {host!r} resolved to non-loopback "
                f"address {addr_str!r}."
            )


def _validate_postgres_url_common(
    raw_url: str | None,
    *,
    env: Mapping[str, str] | None,
    label: str,
) -> URL:
    """Validate driver, query prohibition, libpq env, strict loopback host, port, and app URLs."""
    source_env = os.environ if env is None else env
    _check_forbidden_libpq_env(source_env)

    if raw_url is None or not raw_url.strip():
        raise pytest.UsageError(f"Refusing PostgreSQL test setup: {label} is missing or empty.")

    cleaned = raw_url.strip()
    try:
        parsed = make_url(cleaned)
    except ArgumentError as exc:
        raise pytest.UsageError(
            f"Refusing PostgreSQL test setup: {label} is not a valid URL."
        ) from exc

    if parsed.drivername != "postgresql+psycopg":
        raise pytest.UsageError(
            f"Refusing PostgreSQL test setup: driver must be 'postgresql+psycopg', "
            f"got '{parsed.drivername}'."
        )

    # Fail closed on ANY URL query parameters (?host=, ?hostaddr=, ?port=, ?dbname=,
    # ?service=, ?servicefile=, ?options=, ?target_session_attrs=, etc.).
    if parsed.query:
        bad_keys = ", ".join(sorted(parsed.query.keys()))
        raise pytest.UsageError(
            f"Refusing PostgreSQL test setup: {label} must not contain query parameters "
            f"(found: {bad_keys})."
        )

    raw_host = (parsed.host or "").strip()
    if not raw_host or "," in raw_host or "/" in raw_host or any(ch.isspace() for ch in raw_host):
        raise pytest.UsageError(
            f"Refusing PostgreSQL test setup: {label} must specify a single unambiguous TCP host."
        )

    host_lower = _normalize_host(raw_host)
    if _is_supabase_host(host_lower):
        raise pytest.UsageError(
            "Refusing PostgreSQL test setup: Supabase hosts are strictly forbidden for tests."
        )

    # Strict local-only destination policy: non-loopback hosts are unconditionally refused.
    if host_lower not in LOOPBACK_HOSTS:
        raise pytest.UsageError(
            "Refusing PostgreSQL test setup: only loopback hosts (127.0.0.1, ::1, localhost) "
            f"are permitted for disposable PostgreSQL tests; got '{host_lower}'."
        )

    port = parsed.port if parsed.port is not None else 5432
    if not (1 <= port <= 65535):
        raise pytest.UsageError(
            f"Refusing PostgreSQL test setup: invalid TCP port {port} in {label}."
        )

    _verify_hostname_resolves_loopback_only(host_lower, port)

    url_endpoint = _normalize_url_endpoint(cleaned)
    for app_var in ("GV_DATABASE_URL", "GV_DATABASE_MIGRATION_URL"):
        app_raw = source_env.get(app_var, "").strip()
        if not app_raw:
            continue
        if app_raw == cleaned or (
            url_endpoint is not None and _normalize_url_endpoint(app_raw) == url_endpoint
        ):
            raise pytest.UsageError(
                f"Refusing PostgreSQL test setup: {label} must not target the same database as "
                f"{app_var}."
            )

    return URL.create(
        drivername="postgresql+psycopg",
        username=parsed.username,
        password=parsed.password,
        host=host_lower,
        port=port,
        database=(parsed.database or "").strip(),
        query={},
    )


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
            "explicitly to a disposable local loopback maintenance database."
        )

    return DEFAULT_TEST_POSTGRES_ADMIN_URL


def validate_test_postgres_admin_url(
    admin_url: str | None,
    env: Mapping[str, str] | None = None,
) -> URL:
    """Validate the maintenance PostgreSQL admin URL before any connection attempt is made."""
    canonical = _validate_postgres_url_common(
        admin_url,
        env=env,
        label="GV_TEST_POSTGRES_ADMIN_URL",
    )
    db_name = (canonical.database or "").strip()
    if db_name not in MAINTENANCE_DATABASES:
        raise pytest.UsageError(
            "Refusing PostgreSQL test setup: GV_TEST_POSTGRES_ADMIN_URL must target a "
            f"maintenance database ({sorted(MAINTENANCE_DATABASES)}), got '{db_name}'."
        )
    return canonical


def validate_test_postgres_target_url(
    target_url: str | None,
    env: Mapping[str, str] | None = None,
) -> URL:
    """Validate a disposable test PostgreSQL target URL before any connection attempt."""
    canonical = _validate_postgres_url_common(
        target_url,
        env=env,
        label="disposable PostgreSQL test URL",
    )
    db_name = (canonical.database or "").strip()
    if not _TEST_DB_NAME_RE.match(db_name):
        raise pytest.UsageError(
            "Refusing PostgreSQL test operation: target database must be a run-owned "
            f"gv_test_* database, got '{db_name}'."
        )
    return canonical


def _verify_effective_connection(conn: Connection, expected_url: URL) -> None:
    """Verify the live psycopg connection is loopback and matches the validated port and DB."""
    expected_db = (expected_url.database or "").strip()
    expected_port = expected_url.port if expected_url.port is not None else 5432

    raw_conn = conn.connection.driver_connection
    info = getattr(raw_conn, "info", None)
    if info is None:
        raise RuntimeError("Unable to inspect live PostgreSQL driver connection info.")

    actual_host = _normalize_host(getattr(info, "host", None))
    actual_hostaddr = (getattr(info, "hostaddr", None) or "").strip()
    actual_port = getattr(info, "port", None)
    actual_dbname = (getattr(info, "dbname", None) or "").strip()

    if not actual_host or actual_host.startswith("/"):
        raise RuntimeError(
            f"Refusing PostgreSQL operation: unexpected non-TCP host {actual_host!r}."
        )
    if _is_supabase_host(actual_host):
        raise RuntimeError("Refusing PostgreSQL operation: connected host is a Supabase host.")
    if actual_host not in LOOPBACK_HOSTS:
        raise RuntimeError(
            f"Refusing PostgreSQL operation: effective host {actual_host!r} is not loopback."
        )

    if not actual_hostaddr:
        raise RuntimeError(
            "Refusing PostgreSQL operation: loopback connection missing resolved hostaddr."
        )
    try:
        ip_obj = ipaddress.ip_address(actual_hostaddr.split("%", 1)[0])
    except ValueError as exc:
        raise RuntimeError(
            f"Refusing PostgreSQL operation: invalid resolved hostaddr {actual_hostaddr!r}."
        ) from exc
    if not ip_obj.is_loopback:
        raise RuntimeError(
            f"Refusing PostgreSQL operation: expected loopback hostaddr, got {actual_hostaddr!r}."
        )

    if actual_port != expected_port:
        raise RuntimeError(
            f"Refusing PostgreSQL operation: effective port {actual_port!r} != expected "
            f"{expected_port!r}."
        )
    if actual_dbname != expected_db:
        raise RuntimeError(
            f"Refusing PostgreSQL operation: effective dbname {actual_dbname!r} != expected "
            f"{expected_db!r}."
        )

    server_db = str(conn.execute(text("SELECT current_database()")).scalar_one())
    if server_db != expected_db:
        raise RuntimeError(
            f"Refusing PostgreSQL operation: server current_database() {server_db!r} != "
            f"expected {expected_db!r}."
        )


def _read_database_comment(conn: Connection, db_name: str) -> str | None:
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
    canonical_admin = validate_test_postgres_admin_url(effective_admin_url, env=env)
    canonical_admin_str = canonical_admin.render_as_string(hide_password=False)

    db_name = f"gv_test_{os.getpid()}_{secrets.token_hex(6)}"
    token = secrets.token_hex(16)
    comment = f"gv-test-run:{token}"

    if not _TEST_DB_NAME_RE.match(db_name) or not _TEST_COMMENT_RE.match(comment):
        raise RuntimeError("Generated disposable PostgreSQL test identifier failed safety check.")

    canonical_target = validate_test_postgres_target_url(
        canonical_admin.set(database=db_name).render_as_string(hide_password=False),
        env=env,
    )
    target_url_str = canonical_target.render_as_string(hide_password=False)

    admin_engine = create_engine(
        canonical_admin_str,
        isolation_level="AUTOCOMMIT",
        pool_pre_ping=True,
    )
    created = False
    try:
        try:
            with admin_engine.connect() as conn:
                _verify_effective_connection(conn, canonical_admin)
                conn.execute(text(f'CREATE DATABASE "{db_name}"'))
                created = True
                conn.execute(text(f"COMMENT ON DATABASE \"{db_name}\" IS '{comment}'"))
        except OperationalError as exc:
            raise RuntimeError(
                "PostgreSQL test server is unreachable. Start local Docker PostgreSQL with "
                "`docker compose up -d`, configure GV_TEST_POSTGRES_ADMIN_URL, or deselect "
                'PostgreSQL tests with `pytest -m "not postgres"`.'
            ) from exc

        db_info = DisposablePostgresDatabase(
            db_name=db_name,
            token=token,
            comment=comment,
            url=target_url_str,
            admin_url=canonical_admin_str,
        )
        yield db_info
    finally:
        if created:
            try:
                with admin_engine.connect() as conn:
                    _verify_effective_connection(conn, canonical_admin)
                    observed_comment = _read_database_comment(conn, db_name)
                    if observed_comment != comment:
                        raise RuntimeError(
                            f"Refusing to drop PostgreSQL database '{db_name}': ownership comment "
                            f"mismatch (expected '{comment}', got {observed_comment!r})."
                        )
                    conn.execute(text(f'DROP DATABASE "{db_name}" WITH (FORCE)'))
            finally:
                admin_engine.dispose()
        else:
            admin_engine.dispose()


def reset_owned_test_database_alembic(
    db: DisposablePostgresDatabase,
    env: Mapping[str, str] | None = None,
) -> None:
    """Drop alembic_version only on the validated disposable database owned by this run."""
    if not _TEST_DB_NAME_RE.match(db.db_name) or not _TEST_COMMENT_RE.match(db.comment):
        raise RuntimeError(f"Refusing to reset non-disposable database '{db.db_name}'.")

    canonical_admin = validate_test_postgres_admin_url(db.admin_url, env=env)
    canonical_target = validate_test_postgres_target_url(db.url, env=env)
    if canonical_target.database != db.db_name:
        raise RuntimeError(
            f"Refusing to reset database: URL database '{canonical_target.database}' does not "
            f"match owned database '{db.db_name}'."
        )

    admin_engine = create_engine(
        canonical_admin.render_as_string(hide_password=False),
        pool_pre_ping=True,
    )
    try:
        with admin_engine.connect() as conn:
            _verify_effective_connection(conn, canonical_admin)
            observed_comment = _read_database_comment(conn, db.db_name)
    finally:
        admin_engine.dispose()

    if observed_comment != db.comment:
        raise RuntimeError(
            f"Refusing to reset database '{db.db_name}': ownership comment mismatch."
        )

    target_engine = create_engine(
        canonical_target.render_as_string(hide_password=False),
        pool_pre_ping=True,
    )
    try:
        with target_engine.begin() as conn:
            _verify_effective_connection(conn, canonical_target)
            conn.execute(text("DROP TABLE IF EXISTS alembic_version"))
    finally:
        target_engine.dispose()
