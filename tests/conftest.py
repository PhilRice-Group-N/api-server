"""Shared pytest fixtures parametrizing database tests over SQLite and isolated PostgreSQL."""

from __future__ import annotations

import os
import secrets
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path

import psycopg
import pytest
from alembic.config import Config
from psycopg import sql
from sqlalchemy import Engine
from sqlalchemy.engine import URL

from alembic import command
from app.db.engine import create_db_engine, is_sqlite_url
from scripts.local_postgres import local_connection
from scripts.provision_runtime_group import provision_runtime_group
from tests.pg_isolation import (
    DisposablePostgresDatabase,
    disposable_postgres_database,
    reset_owned_test_database_alembic,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
ALEMBIC_INI = REPO_ROOT / "alembic.ini"


def make_alembic_config(database_url: str) -> Config:
    """Create an Alembic Config targeting the given database URL."""
    cfg = Config(str(ALEMBIC_INI))
    cfg.set_main_option("script_location", str((REPO_ROOT / "alembic").resolve()))
    cfg.attributes["database_url"] = database_url
    return cfg


@pytest.fixture(autouse=True)
def _isolated_blob_root(
    tmp_path_factory: pytest.TempPathFactory,
    monkeypatch: pytest.MonkeyPatch,
) -> Path:
    """Set GV_BLOB_ROOT to a created per-test temporary directory."""
    blob_root = tmp_path_factory.mktemp("gv_blobs")
    monkeypatch.setenv("GV_BLOB_ROOT", str(blob_root))
    return blob_root


@pytest.fixture
def isolated_postgres() -> Iterator[Engine]:
    """Give each case a fresh cluster so it never changes the shared test roles."""
    if "GV_TEST_POSTGRES_ADMIN_URL" not in os.environ:
        pytest.skip("Set GV_TEST_POSTGRES_ADMIN_URL to run M1 PostgreSQL acceptance tests.")

    password = secrets.token_urlsafe(24)
    container = subprocess.check_output(
        [
            "docker",
            "run",
            "--detach",
            "--rm",
            "--publish",
            "127.0.0.1::5432",
            "--env",
            "POSTGRES_PASSWORD",
            "--env",
            "POSTGRES_DB=grainvision_test",
            "postgres:17",
        ],
        env={**os.environ, "POSTGRES_PASSWORD": password},
        text=True,
        timeout=120,
    ).strip()
    try:
        endpoint = subprocess.check_output(
            ["docker", "port", container, "5432/tcp"], text=True, timeout=10
        ).strip()
        host, port = endpoint.split(":")
        assert host == "127.0.0.1"
        url = URL.create(
            "postgresql+psycopg",
            username="postgres",
            password=password,
            host=host,
            port=int(port),
            database="grainvision_test",
        )
        deadline = time.monotonic() + 30
        while True:
            try:
                with local_connection(url.render_as_string(hide_password=False)) as conn:
                    assert conn.info.server_version // 10_000 == 17
                break
            except psycopg.OperationalError:
                if time.monotonic() >= deadline:
                    pytest.fail(
                        "The disposable PostgreSQL 17 container did not accept connections."
                    )
                time.sleep(0.25)

        engine = create_db_engine(url.render_as_string(hide_password=False))
        try:
            yield engine
        finally:
            engine.dispose()
    finally:
        subprocess.run(["docker", "stop", container], check=True, capture_output=True, timeout=30)


@pytest.fixture
def non_superuser_postgres_url(isolated_postgres: Engine) -> str:
    password = secrets.token_urlsafe(24)
    admin_url = isolated_postgres.url.render_as_string(hide_password=False)
    with local_connection(admin_url) as conn:
        conn.execute(
            sql.SQL("CREATE ROLE migration_owner LOGIN NOSUPERUSER CREATEROLE PASSWORD {}").format(
                sql.Literal(password)
            )
        )
        conn.execute("ALTER DATABASE grainvision_test OWNER TO migration_owner")
        # Stock PostgreSQL defaults to error. Supply the safe effective value for fallback.
        conn.execute("ALTER ROLE migration_owner SET log_min_error_statement = 'panic'")
    owner_url = isolated_postgres.url.set(username="migration_owner", password=password)
    url = owner_url.render_as_string(hide_password=False)
    with local_connection(url) as conn:
        provision_runtime_group(conn)
        assert conn.execute(
            """
            SELECT grantor, admin_option, inherit_option, set_option
            FROM pg_catalog.pg_auth_members
            WHERE roleid = 'gv_runtime'::regrole AND member = current_user::regrole
            """
        ).fetchall() == [(10, True, False, False)]
        assert conn.execute(
            "SELECT has_parameter_privilege('log_min_duration_sample', 'SET')"
        ).fetchone() == (False,)
    return url


@pytest.fixture(scope="session")
def _session_postgres_test_db() -> Iterator[DisposablePostgresDatabase]:
    """Create one disposable PostgreSQL database owned by this test session."""
    with disposable_postgres_database() as db_info:
        with local_connection(db_info.admin_url) as conn:
            provision_runtime_group(conn)
        yield db_info


@pytest.fixture(
    params=[
        "sqlite",
        pytest.param("postgres", marks=pytest.mark.postgres),
    ]
)
def db_url(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[str]:
    """Yield a clean database URL for SQLite (WAL) and an isolated disposable PostgreSQL DB."""
    if request.param == "sqlite":
        yield f"sqlite:///{tmp_path / 'grainvision_test.db'}"
        return

    if request.param == "postgres_non_superuser":
        yield request.getfixturevalue("non_superuser_postgres_url")
        return

    pg_db: DisposablePostgresDatabase = request.getfixturevalue("_session_postgres_test_db")
    reset_owned_test_database_alembic(pg_db)
    try:
        yield pg_db.url
    finally:
        reset_owned_test_database_alembic(pg_db)


@pytest.fixture()
def migrated_db_url(db_url: str) -> Iterator[str]:
    """Yield a database URL upgraded to Alembic head on both engines."""
    cfg = make_alembic_config(db_url)
    command.upgrade(cfg, "head")
    try:
        yield db_url
    finally:
        if not is_sqlite_url(db_url):
            command.downgrade(cfg, "base")
