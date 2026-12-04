"""PostgreSQL migration preconditions and platform ACLs on disposable clusters."""

from __future__ import annotations

import os
import secrets
import subprocess
import time
from collections.abc import Iterator

import psycopg
import pytest
from sqlalchemy import Engine
from sqlalchemy.engine import URL
from sqlalchemy.exc import DBAPIError

from alembic import command
from app.db.engine import create_db_engine
from scripts.local_postgres import local_connection
from scripts.provision_runtime_group import provision_runtime_group
from tests.conftest import make_alembic_config

pytestmark = pytest.mark.postgres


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


def _assert_identity_upgrade_failed(engine: Engine, message: str) -> None:
    cfg = make_alembic_config(engine.url.render_as_string(hide_password=False))
    with pytest.raises(DBAPIError, match=message):
        command.upgrade(cfg, "head")

    with engine.connect() as conn:
        assert conn.exec_driver_sql("SELECT to_regnamespace('gv') IS NULL").scalar_one()
        assert (
            conn.exec_driver_sql("SELECT version_num FROM public.alembic_version").scalar_one()
            == "0000_baseline"
        )


@pytest.mark.parametrize(
    "role_ddl", [None, "CREATE ROLE gv_runtime LOGIN"], ids=["missing", "mismatched"]
)
def test_m1_upgrade_requires_matching_runtime_group(
    isolated_postgres: Engine, role_ddl: str | None
) -> None:
    cfg = make_alembic_config(isolated_postgres.url.render_as_string(hide_password=False))
    command.upgrade(cfg, "0000_baseline")
    if role_ddl is not None:
        with isolated_postgres.begin() as conn:
            conn.exec_driver_sql(role_ddl)

    _assert_identity_upgrade_failed(
        isolated_postgres, "gv_runtime is missing or does not match the required policy"
    )


def test_m1_upgrade_refuses_runtime_inherited_public_create(isolated_postgres: Engine) -> None:
    url = isolated_postgres.url.render_as_string(hide_password=False)
    cfg = make_alembic_config(url)
    command.upgrade(cfg, "0000_baseline")
    with local_connection(url) as conn:
        provision_runtime_group(conn)
    acl_query = "SELECT nspacl::text FROM pg_catalog.pg_namespace WHERE nspname = 'public'"
    with isolated_postgres.begin() as conn:
        conn.exec_driver_sql("GRANT CREATE ON SCHEMA public TO PUBLIC")
        original_acl = conn.exec_driver_sql(acl_query).scalar_one()

    _assert_identity_upgrade_failed(isolated_postgres, "gv_runtime has effective CREATE")

    with isolated_postgres.connect() as conn:
        assert conn.exec_driver_sql(acl_query).scalar_one() == original_acl
        assert conn.exec_driver_sql(
            "SELECT has_schema_privilege('gv_runtime', 'public', 'CREATE')"
        ).scalar_one()


def test_m1_revokes_platform_defaults_from_protected_objects(isolated_postgres: Engine) -> None:
    url = isolated_postgres.url.render_as_string(hide_password=False)
    with local_connection(url) as conn:
        provision_runtime_group(conn)
    with isolated_postgres.begin() as conn:
        for role in ("anon", "authenticated", "service_role", "public_acl_probe"):
            conn.exec_driver_sql(f"CREATE ROLE {role} NOLOGIN")
        for object_type in ("SCHEMAS", "TABLES", "FUNCTIONS"):
            conn.exec_driver_sql(
                f"ALTER DEFAULT PRIVILEGES GRANT ALL ON {object_type} "
                "TO anon, authenticated, service_role"
            )
        conn.exec_driver_sql("CREATE SCHEMA acl_control")
        conn.exec_driver_sql("CREATE TABLE acl_control.sample (id integer)")
        conn.exec_driver_sql(
            "CREATE FUNCTION acl_control.sample() RETURNS integer LANGUAGE SQL AS 'SELECT 1'"
        )
        assert conn.exec_driver_sql(
            """
            SELECT has_schema_privilege('anon', 'acl_control', 'USAGE')
               AND has_table_privilege('anon', 'acl_control.sample', 'SELECT')
               AND has_function_privilege('anon', 'acl_control.sample()', 'EXECUTE')
            """
        ).scalar_one()

    command.upgrade(make_alembic_config(url), "head")

    with isolated_postgres.connect() as conn:
        offending_roles = (
            conn.exec_driver_sql(
                """
            SELECT rolname FROM pg_catalog.pg_roles
            WHERE rolname IN ('anon', 'authenticated', 'service_role', 'public_acl_probe')
            AND (
                has_schema_privilege(rolname, 'gv', 'USAGE,CREATE')
                OR has_table_privilege(rolname, 'gv.users',
                    'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
                OR has_any_column_privilege(rolname, 'gv.users', 'SELECT,INSERT,UPDATE,REFERENCES')
                OR has_table_privilege(rolname, 'gv.audit_events',
                    'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
                OR has_table_privilege(rolname, 'public.alembic_version',
                    'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
                OR has_function_privilege(rolname, 'gv.protect_user_update()', 'EXECUTE')
                OR has_function_privilege(rolname, 'gv.refuse_identity_mutation()', 'EXECUTE')
            )
            """
            )
            .scalars()
            .all()
        )
        assert offending_roles == []
