"""PostgreSQL migration preconditions and platform ACLs on disposable clusters."""

from __future__ import annotations

import secrets

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import Engine
from sqlalchemy.exc import DBAPIError

from alembic import command
from app.db.engine import create_db_engine
from scripts.local_postgres import ProvisioningError, local_connection
from scripts.provision_db_login import provision_login
from scripts.provision_runtime_group import provision_runtime_group
from tests.conftest import make_alembic_config

pytestmark = pytest.mark.postgres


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


@pytest.mark.parametrize(
    "membership_change",
    [
        pytest.param(
            (
                "CREATE ROLE extra_admin LOGIN",
                "GRANT gv_runtime TO extra_admin WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
            ),
            id="extra-admin",
        ),
        pytest.param(
            ("GRANT gv_runtime TO migration_owner WITH INHERIT TRUE",), id="creator-inherit"
        ),
        pytest.param(("GRANT gv_runtime TO migration_owner WITH SET TRUE",), id="creator-set"),
        pytest.param(
            # An ordinary GRANT from a non-bootstrap grantor requires another admin row.
            # Change only the grantor in this disposable catalog to isolate the predicate.
            (
                "CREATE ROLE other_grantor",
                "UPDATE pg_catalog.pg_auth_members SET grantor = 'other_grantor'::regrole "
                "WHERE roleid = 'gv_runtime'::regrole AND member = 'migration_owner'::regrole",
            ),
            id="different-grantor",
        ),
    ],
)
def test_m1_upgrade_refuses_other_runtime_admin_memberships(
    isolated_postgres: Engine,
    non_superuser_postgres_url: str,
    membership_change: tuple[str, ...],
) -> None:
    command.upgrade(make_alembic_config(non_superuser_postgres_url), "0000_baseline")
    with isolated_postgres.begin() as conn:
        for statement in membership_change:
            conn.exec_driver_sql(statement)

    owner = create_db_engine(non_superuser_postgres_url)
    try:
        _assert_identity_upgrade_failed(
            owner, "gv_runtime is missing or does not match the required policy"
        )
    finally:
        owner.dispose()


@pytest.mark.parametrize("rotate", [False, True], ids=["create", "rotate"])
@pytest.mark.parametrize(
    ("parameter", "unsafe_value"),
    [
        ("log_min_duration_sample", "0"),
        ("log_transaction_sample_rate", "1"),
        ("debug_print_parse", "on"),
        ("debug_print_rewritten", "on"),
    ],
)
def test_non_superuser_login_provisioning_refuses_unsafe_logging(
    isolated_postgres: Engine,
    non_superuser_postgres_url: str,
    rotate: bool,
    parameter: str,
    unsafe_value: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if rotate:
        original_password = secrets.token_urlsafe(24)
        with local_connection(non_superuser_postgres_url) as conn:
            provision_login(conn, "gv_api", original_password)

    with isolated_postgres.begin() as conn:
        conn.exec_driver_sql(
            sql.SQL("ALTER ROLE migration_owner SET {} = {}")
            .format(sql.Identifier(parameter), sql.Literal(unsafe_value))
            .as_string()
        )

    with local_connection(non_superuser_postgres_url) as conn:
        if parameter.startswith("debug_print_"):
            # These settings are user-settable. Inject a server-side 42501 to exercise
            # the savepoint and effective-value check against the live server.
            execute = conn.execute

            def deny_debug_setting(query, *args, **kwargs):
                if isinstance(query, sql.Composed) and query.as_string(conn).startswith(
                    f'SET LOCAL "{parameter}"'
                ):
                    return execute("DO $$ BEGIN RAISE insufficient_privilege; END $$")
                return execute(query, *args, **kwargs)

            monkeypatch.setattr(conn, "execute", deny_debug_setting)

        if parameter == "log_transaction_sample_rate":

            def unexpected_transaction(*args, **kwargs):
                pytest.fail("Provisioning started a transaction with an unsafe sample rate.")

            monkeypatch.setattr(conn, "transaction", unexpected_transaction)

        with pytest.raises(ProvisioningError, match=f"unsafe {parameter} setting"):
            provision_login(conn, "gv_api", secrets.token_urlsafe(24))

        assert conn.info.transaction_status == psycopg.pq.TransactionStatus.IDLE

    if rotate:
        url = isolated_postgres.url.set(username="gv_api", password=original_password)
        with local_connection(url.render_as_string(hide_password=False)) as conn:
            assert conn.execute("SELECT current_user").fetchone() == ("gv_api",)
    else:
        with isolated_postgres.connect() as conn:
            assert conn.exec_driver_sql("SELECT to_regrole('gv_api') IS NULL").scalar_one()


def test_superuser_provisions_login_with_unsafe_session_defaults(isolated_postgres: Engine) -> None:
    url = isolated_postgres.url.render_as_string(hide_password=False)
    with local_connection(url) as conn:
        provision_runtime_group(conn)
        conn.execute("ALTER ROLE postgres SET log_transaction_sample_rate = 1")
        conn.execute("ALTER ROLE postgres SET debug_print_parse = on")
        conn.execute("ALTER ROLE postgres SET debug_print_rewritten = on")

    for _ in range(2):
        password = secrets.token_urlsafe(24)
        with local_connection(url) as conn:
            provision_login(conn, "gv_api", password)
            assert conn.execute(
                "SELECT current_setting('log_transaction_sample_rate'), "
                "current_setting('debug_print_parse'), current_setting('debug_print_rewritten')"
            ).fetchone() == ("0", "on", "on")

        login_url = isolated_postgres.url.set(username="gv_api", password=password)
        with local_connection(login_url.render_as_string(hide_password=False)) as conn:
            assert conn.execute("SELECT current_user").fetchone() == ("gv_api",)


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
