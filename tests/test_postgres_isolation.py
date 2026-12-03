"""Regression tests for GV-A01 PostgreSQL test database isolation and safety guards."""

from __future__ import annotations

import hashlib
import secrets
import socket
from types import SimpleNamespace

import pytest
import sqlalchemy
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url

import app.db.engine as app_db_engine
import tests.pg_isolation as pg_isolation
from alembic import command
from tests.conftest import make_alembic_config
from tests.pg_isolation import (
    DisposablePostgresDatabase,
    _verify_effective_connection,
    disposable_postgres_database,
    reset_owned_test_database_alembic,
    resolve_test_postgres_admin_url,
    validate_test_postgres_admin_url,
    validate_test_postgres_target_url,
)


def _forbid_connection(*_args: object, **_kwargs: object) -> object:
    raise AssertionError("Guard must refuse unsafe target BEFORE any database connection attempt.")


def _patch_no_connect(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pg_isolation, "create_engine", _forbid_connection)
    monkeypatch.setattr(sqlalchemy, "create_engine", _forbid_connection)
    monkeypatch.setattr(app_db_engine, "create_db_engine", _forbid_connection)


@pytest.mark.parametrize(
    "unsafe_url",
    [
        "postgresql+psycopg://postgres:pw@db.exampleproj.supabase.co:5432/postgres",
        "postgresql+psycopg://postgres:pw@aws-0-ap-southeast-1.pooler.supabase.com:5432/postgres",
        "postgresql+psycopg://postgres:pw@supabase.co:5432/postgres",
        "postgresql+psycopg://postgres:pw@supabase.com:5432/postgres",
        "postgresql+psycopg://postgres:pw@custom.supabase.internal:5432/postgres",
    ],
)
def test_guard_refuses_supabase_hosts_before_connection(
    monkeypatch: pytest.MonkeyPatch,
    unsafe_url: str,
) -> None:
    _patch_no_connect(monkeypatch)
    host = make_url(unsafe_url).host or ""
    env = {"GV_TEST_POSTGRES_ALLOWED_HOSTS": host}
    with pytest.raises(pytest.UsageError, match="Supabase"):
        with disposable_postgres_database(admin_url=unsafe_url, env=env):
            pass


@pytest.mark.parametrize(
    "unsafe_url",
    [
        "postgresql+psycopg://gv_dev:pw@10.0.0.15:5432/postgres",
        "postgresql+psycopg://gv_dev:pw@db.example.org:5432/postgres",
    ],
)
def test_guard_refuses_non_loopback_hosts_before_connection(
    monkeypatch: pytest.MonkeyPatch,
    unsafe_url: str,
) -> None:
    _patch_no_connect(monkeypatch)
    with pytest.raises(pytest.UsageError, match="loopback"):
        with disposable_postgres_database(admin_url=unsafe_url, env={}):
            pass


@pytest.mark.parametrize("app_var", ["GV_DATABASE_URL", "GV_DATABASE_MIGRATION_URL"])
def test_guard_refuses_app_or_migration_url_equality_before_connection(
    monkeypatch: pytest.MonkeyPatch,
    app_var: str,
) -> None:
    _patch_no_connect(monkeypatch)
    url = "postgresql+psycopg://gv_dev:local_pw@127.0.0.1:55432/postgres"
    env = {app_var: url}
    with pytest.raises(pytest.UsageError, match=app_var):
        with disposable_postgres_database(admin_url=url, env=env):
            pass


@pytest.mark.parametrize(
    "unsafe_url",
    [
        "sqlite:///./var/grainvision_test.db",
        "postgresql://gv_dev:pw@127.0.0.1:55432/postgres",
        "postgresql+psycopg2://gv_dev:pw@127.0.0.1:55432/postgres",
    ],
)
def test_guard_refuses_wrong_driver_before_connection(
    monkeypatch: pytest.MonkeyPatch,
    unsafe_url: str,
) -> None:
    _patch_no_connect(monkeypatch)
    with pytest.raises(pytest.UsageError, match="postgresql\\+psycopg"):
        with disposable_postgres_database(admin_url=unsafe_url, env={}):
            pass


@pytest.mark.parametrize(
    "unsafe_url",
    [
        "postgresql+psycopg://gv_dev:pw@127.0.0.1:55432/grainvision_dev",
        "postgresql+psycopg://gv_dev:pw@127.0.0.1:55432/custom_app_db",
        "postgresql+psycopg://gv_dev:pw@127.0.0.1:55432/",
    ],
)
def test_guard_refuses_non_maintenance_database_before_connection(
    monkeypatch: pytest.MonkeyPatch,
    unsafe_url: str,
) -> None:
    _patch_no_connect(monkeypatch)
    with pytest.raises(pytest.UsageError, match="maintenance database"):
        with disposable_postgres_database(admin_url=unsafe_url, env={}):
            pass


def test_guard_refuses_missing_or_empty_config_before_connection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_no_connect(monkeypatch)

    with pytest.raises(pytest.UsageError, match="missing or empty"):
        validate_test_postgres_admin_url(None, env={})

    with pytest.raises(pytest.UsageError, match="missing or empty"):
        validate_test_postgres_admin_url("   ", env={})

    with pytest.raises(pytest.UsageError, match="empty"):
        with disposable_postgres_database(env={"GV_TEST_POSTGRES_ADMIN_URL": ""}):
            pass

    with pytest.raises(pytest.UsageError, match="CI"):
        with disposable_postgres_database(env={"CI": "true"}):
            pass


def test_guard_accepts_loopback_hosts_only() -> None:
    for host in ("127.0.0.1", "localhost", "[::1]"):
        parsed = validate_test_postgres_admin_url(
            f"postgresql+psycopg://gv_dev:pw@{host}:55432/postgres",
            env={},
        )
        assert parsed.database == "postgres"


@pytest.mark.parametrize("ci_value", ["false", "true", ""])
def test_guard_refuses_non_loopback_host_even_with_legacy_allowlist_env(
    monkeypatch: pytest.MonkeyPatch,
    ci_value: str,
) -> None:
    """Reproduce Codex 018 GV-A01 bypass: non-loopback host is refused regardless of allowlist."""
    _patch_no_connect(monkeypatch)
    remote_url = "postgresql+psycopg://gv_dev:pw@postgres.invalid:5432/postgres"
    env = {
        "CI": ci_value,
        "GV_TEST_POSTGRES_ALLOWED_HOSTS": "postgres.invalid",
    }
    with pytest.raises(pytest.UsageError, match="loopback"):
        with disposable_postgres_database(admin_url=remote_url, env=env):
            pass

    remote_target = "postgresql+psycopg://gv_dev:pw@postgres.invalid:5432/gv_test_1_0123456789ab"
    with pytest.raises(pytest.UsageError, match="loopback"):
        validate_test_postgres_target_url(remote_target, env=env)


def test_guard_refuses_hostname_resolving_to_non_loopback_ip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A loopback hostname resolving to a non-loopback IP is refused before connecting."""
    _patch_no_connect(monkeypatch)

    def _fake_getaddrinfo(_host: str, _port: int, **_kwargs: object) -> list[tuple[object, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", 55432))]

    monkeypatch.setattr(pg_isolation.socket, "getaddrinfo", _fake_getaddrinfo)
    with pytest.raises(pytest.UsageError, match="non-loopback address"):
        with disposable_postgres_database(
            admin_url="postgresql+psycopg://gv_dev:pw@localhost:55432/postgres",
            env={},
        ):
            pass


@pytest.mark.parametrize(
    "override_url",
    [
        "postgresql+psycopg://gv_dev:pw@127.0.0.1:55432/postgres?host=db.example.supabase.co",
        "postgresql+psycopg://gv_dev:pw@127.0.0.1:55432/postgres?host=10.0.0.15",
        "postgresql+psycopg://gv_dev:pw@127.0.0.1:55432/postgres?host=/var/run/postgresql",
        "postgresql+psycopg://gv_dev:pw@127.0.0.1:55432/postgres?hostaddr=10.0.0.15",
        "postgresql+psycopg://gv_dev:pw@127.0.0.1:55432/postgres?port=5432",
        "postgresql+psycopg://gv_dev:pw@127.0.0.1:55432/postgres?dbname=grainvision_dev",
        "postgresql+psycopg://gv_dev:pw@127.0.0.1:55432/postgres?service=supabase_prod",
        "postgresql+psycopg://gv_dev:pw@127.0.0.1:55432/postgres?servicefile=/tmp/pg_service.conf",
        "postgresql+psycopg://gv_dev:pw@127.0.0.1:55432/postgres?options=-c%20search_path=public",
        "postgresql+psycopg://gv_dev:pw@127.0.0.1:55432/postgres?target_session_attrs=read-write",
    ],
)
def test_guard_refuses_url_query_connection_overrides_before_connection(
    monkeypatch: pytest.MonkeyPatch,
    override_url: str,
) -> None:
    _patch_no_connect(monkeypatch)
    with pytest.raises(pytest.UsageError, match="query parameters"):
        with disposable_postgres_database(admin_url=override_url, env={}):
            pass


@pytest.mark.parametrize(
    ("env_key", "env_val"),
    [
        ("PGHOST", "db.example.supabase.co"),
        ("PGHOSTADDR", "10.0.0.15"),
        ("PGPORT", "5432"),
        ("PGDATABASE", "grainvision_dev"),
        ("PGSERVICE", "prod_service"),
        ("PGSERVICEFILE", "/tmp/pg_service.conf"),
        ("PGSYSCONFDIR", "/tmp/pg_conf"),
        ("PGOPTIONS", "-c search_path=public"),
        ("PGTARGETSESSIONATTRS", "read-write"),
    ],
)
def test_guard_refuses_libpq_env_connection_overrides_before_connection(
    monkeypatch: pytest.MonkeyPatch,
    env_key: str,
    env_val: str,
) -> None:
    _patch_no_connect(monkeypatch)
    valid_url = "postgresql+psycopg://gv_dev:pw@127.0.0.1:55432/postgres"
    with pytest.raises(pytest.UsageError, match=env_key):
        with disposable_postgres_database(admin_url=valid_url, env={env_key: env_val}):
            pass


def test_guard_refuses_loopback_equivalent_dev_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_no_connect(monkeypatch)

    # localhost vs 127.0.0.1 on the same port/db is refused even with different username
    with pytest.raises(pytest.UsageError, match="GV_DATABASE_URL"):
        validate_test_postgres_admin_url(
            "postgresql+psycopg://gv_dev:pw@127.0.0.1:55432/postgres",
            env={"GV_DATABASE_URL": "postgresql+psycopg://other_user:pw@localhost:55432/postgres"},
        )


def test_target_url_validation_and_reset_refuse_overrides_before_connection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_no_connect(monkeypatch)

    with pytest.raises(pytest.UsageError, match="query parameters"):
        validate_test_postgres_target_url(
            "postgresql+psycopg://gv_dev:pw@127.0.0.1:55432/gv_test_1_0123456789ab?dbname=grainvision_dev",
            env={},
        )

    with pytest.raises(pytest.UsageError, match="gv_test_"):
        validate_test_postgres_target_url(
            "postgresql+psycopg://gv_dev:pw@127.0.0.1:55432/grainvision_dev",
            env={},
        )

    tampered_db = DisposablePostgresDatabase(
        db_name="gv_test_1_0123456789ab",
        token="0" * 32,
        comment="gv-test-run:" + "0" * 32,
        url="postgresql+psycopg://gv_dev:pw@127.0.0.1:55432/gv_test_1_0123456789ab?dbname=grainvision_dev",
        admin_url="postgresql+psycopg://gv_dev:pw@127.0.0.1:55432/postgres",
    )
    with pytest.raises(pytest.UsageError, match="query parameters"):
        reset_owned_test_database_alembic(tampered_db, env={})


def test_effective_connection_verification_rejects_mismatched_live_target() -> None:
    expected = validate_test_postgres_admin_url(
        "postgresql+psycopg://gv_dev:pw@127.0.0.1:55432/postgres",
        env={},
    )

    def _fake_conn(
        *,
        host: str = "127.0.0.1",
        hostaddr: str = "127.0.0.1",
        port: int = 55432,
        dbname: str = "postgres",
        server_db: str = "postgres",
    ) -> object:
        info = SimpleNamespace(host=host, hostaddr=hostaddr, port=port, dbname=dbname)
        raw = SimpleNamespace(info=info)
        return SimpleNamespace(
            connection=SimpleNamespace(driver_connection=raw),
            execute=lambda _stmt: SimpleNamespace(scalar_one=lambda: server_db),
        )

    # Matching target passes
    _verify_effective_connection(_fake_conn(), expected)  # type: ignore[arg-type]

    # Redirected IP (non-loopback hostaddr) fails
    with pytest.raises(RuntimeError, match="loopback"):
        _verify_effective_connection(_fake_conn(hostaddr="203.0.113.10"), expected)  # type: ignore[arg-type]

    # Non-loopback effective host fails even if port and dbname match
    with pytest.raises(RuntimeError, match="loopback"):
        _verify_effective_connection(
            _fake_conn(host="postgres.invalid", hostaddr="203.0.113.10"),  # type: ignore[arg-type]
            expected,
        )

    # Redirected Unix socket fails
    with pytest.raises(RuntimeError, match="non-TCP"):
        _verify_effective_connection(_fake_conn(host="/var/run/postgresql"), expected)  # type: ignore[arg-type]

    # Redirected port fails
    with pytest.raises(RuntimeError, match="port"):
        _verify_effective_connection(_fake_conn(port=5432), expected)  # type: ignore[arg-type]

    # Redirected dbname fails
    with pytest.raises(RuntimeError, match="dbname"):
        _verify_effective_connection(_fake_conn(dbname="grainvision_dev"), expected)  # type: ignore[arg-type]

    # Server current_database() mismatch fails
    with pytest.raises(RuntimeError, match="current_database"):
        _verify_effective_connection(_fake_conn(server_db="grainvision_dev"), expected)  # type: ignore[arg-type]


def _list_databases(admin_url: str) -> set[str]:
    engine = create_engine(admin_url, pool_pre_ping=True)
    try:
        with engine.connect() as conn:
            rows = conn.execute(text("SELECT datname FROM pg_catalog.pg_database")).scalars().all()
            return set(rows)
    finally:
        engine.dispose()


def _snapshot_database_readonly(db_url: str) -> tuple[list[str] | None, dict[str, str]]:
    """Return a read-only snapshot of alembic_version and checksums of all public user tables."""
    engine = create_engine(db_url, pool_pre_ping=True)
    try:
        inspector = inspect(engine)
        table_names = sorted(inspector.get_table_names(schema="public"))
        alembic_revisions: list[str] | None = None
        table_checksums: dict[str, str] = {}

        with engine.connect() as conn:
            if "alembic_version" in table_names:
                alembic_revisions = sorted(
                    str(row)
                    for row in conn.execute(text("SELECT version_num FROM public.alembic_version"))
                    .scalars()
                    .all()
                )

            for tbl in table_names:
                if tbl == "alembic_version":
                    continue
                quoted = tbl.replace('"', '""')
                rows = conn.execute(text(f'SELECT * FROM public."{quoted}"')).fetchall()
                serialized = "\n".join(sorted(repr(tuple(r)) for r in rows)).encode("utf-8")
                table_checksums[tbl] = hashlib.sha256(serialized).hexdigest()

        return alembic_revisions, table_checksums
    finally:
        engine.dispose()


@pytest.mark.postgres
def test_disposable_lifecycle_preserves_adjacent_sentinel_database() -> None:
    admin_url = resolve_test_postgres_admin_url()
    parsed_admin = validate_test_postgres_admin_url(admin_url)

    sentinel_token = secrets.token_hex(8)
    sentinel_db = f"gv_sentinel_{sentinel_token}"
    sentinel_comment = f"gv-sentinel:{sentinel_token}"
    sentinel_url = parsed_admin.set(database=sentinel_db).render_as_string(hide_password=False)

    admin_engine = create_engine(admin_url, isolation_level="AUTOCOMMIT", pool_pre_ping=True)
    sentinel_created = False
    try:
        with admin_engine.connect() as conn:
            conn.execute(text(f'CREATE DATABASE "{sentinel_db}"'))
            sentinel_created = True
            conn.execute(text(f"COMMENT ON DATABASE \"{sentinel_db}\" IS '{sentinel_comment}'"))

        sentinel_engine = create_engine(sentinel_url, pool_pre_ping=True)
        try:
            with sentinel_engine.begin() as conn:
                conn.execute(
                    text("CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL)")
                )
                conn.execute(
                    text("INSERT INTO alembic_version (version_num) VALUES ('sentinel_rev')")
                )
                conn.execute(
                    text("CREATE TABLE sentinel_data (id INTEGER PRIMARY KEY, payload TEXT)")
                )
                conn.execute(
                    text("INSERT INTO sentinel_data (id, payload) VALUES (1, 'must_remain_intact')")
                )
        finally:
            sentinel_engine.dispose()

        with disposable_postgres_database(admin_url=admin_url) as run_db:
            cfg = make_alembic_config(run_db.url)
            command.upgrade(cfg, "head")
            command.downgrade(cfg, "base")

        sentinel_engine = create_engine(sentinel_url, pool_pre_ping=True)
        try:
            with sentinel_engine.connect() as conn:
                rev = conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
                row = conn.execute(text("SELECT id, payload FROM sentinel_data")).one()
            assert rev == "sentinel_rev"
            assert tuple(row) == (1, "must_remain_intact")
        finally:
            sentinel_engine.dispose()
    finally:
        if sentinel_created:
            with admin_engine.connect() as conn:
                observed = conn.execute(
                    text(
                        "SELECT pg_catalog.shobj_description(oid, 'pg_database') "
                        "FROM pg_catalog.pg_database WHERE datname = :db_name"
                    ),
                    {"db_name": sentinel_db},
                ).scalar_one_or_none()
                assert observed == sentinel_comment
                conn.execute(text(f'DROP DATABASE "{sentinel_db}" WITH (FORCE)'))
        admin_engine.dispose()


@pytest.mark.postgres
def test_disposable_lifecycle_preserves_existing_developer_database_readonly() -> None:
    admin_url = resolve_test_postgres_admin_url()
    parsed_admin = validate_test_postgres_admin_url(admin_url)

    existing_dbs = _list_databases(admin_url)
    if "grainvision_dev" not in existing_dbs:
        return

    dev_url = parsed_admin.set(database="grainvision_dev").render_as_string(hide_password=False)
    before_revs, before_checksums = _snapshot_database_readonly(dev_url)

    with disposable_postgres_database(admin_url=admin_url) as run_db:
        cfg = make_alembic_config(run_db.url)
        command.upgrade(cfg, "head")
        command.downgrade(cfg, "base")

    after_revs, after_checksums = _snapshot_database_readonly(dev_url)
    assert after_revs == before_revs
    assert after_checksums == before_checksums


@pytest.mark.postgres
def test_disposable_lifecycle_drops_only_owned_database_on_teardown() -> None:
    admin_url = resolve_test_postgres_admin_url()
    dbs_before = _list_databases(admin_url)

    created_db_name: str
    with disposable_postgres_database(admin_url=admin_url) as run_db:
        created_db_name = run_db.db_name
        dbs_during = _list_databases(admin_url)
        assert created_db_name in dbs_during

        admin_engine = create_engine(admin_url, pool_pre_ping=True)
        try:
            with admin_engine.connect() as conn:
                observed_comment = conn.execute(
                    text(
                        "SELECT pg_catalog.shobj_description(oid, 'pg_database') "
                        "FROM pg_catalog.pg_database WHERE datname = :db_name"
                    ),
                    {"db_name": created_db_name},
                ).scalar_one_or_none()
            assert observed_comment == run_db.comment
        finally:
            admin_engine.dispose()

    dbs_after = _list_databases(admin_url)
    assert created_db_name not in dbs_after
    assert dbs_after == dbs_before
