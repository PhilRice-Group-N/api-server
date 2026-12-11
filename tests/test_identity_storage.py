"""Acceptance coverage for the M1 migration, restricted login, and storage ports."""

from __future__ import annotations

import os
import secrets
import subprocess
import sys
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta
from threading import Event
from uuid import UUID, uuid4

import pytest
from alembic.util import CommandError
from fastapi.testclient import TestClient
from psycopg import sql
from sqlalchemy import Engine, inspect, select, text
from sqlalchemy.exc import DBAPIError, IntegrityError, StatementError

from alembic import command
from app.config import Settings
from app.db.engine import create_db_engine, parse_database_url
from app.db.identity import DatabaseUnitOfWorkFactory
from app.domain.identity_contract import (
    AuditEventRecord,
    PageQuery,
    RecordNotFound,
    UniquenessConflict,
    UserChanges,
    UserRecord,
    VersionConflict,
)
from app.main import create_app
from app.models.identity import AuditEvent, User
from scripts.local_postgres import local_connection
from scripts.provision_db_login import provision_login
from tests.conftest import make_alembic_config
from tests.fakes.identity import FakeIdentityStorage
from tests.pg_isolation import DisposablePostgresDatabase, disposable_postgres_database

NOW = datetime(2026, 12, 4, microsecond=123456, tzinfo=UTC)
LATER = NOW + timedelta(seconds=1)


@pytest.fixture(autouse=True)
def _require_explicit_postgres(request: pytest.FixtureRequest) -> None:
    if (
        request.node.get_closest_marker("postgres")
        and "GV_TEST_POSTGRES_ADMIN_URL" not in os.environ
    ):
        pytest.skip("Set GV_TEST_POSTGRES_ADMIN_URL to run M1 PostgreSQL acceptance tests.")


@pytest.fixture
def owner_engine(migrated_db_url: str) -> Iterator[Engine]:
    engine = create_db_engine(migrated_db_url)
    try:
        yield engine
    finally:
        engine.dispose()


def _admin(*, creator: UUID | None = None, user_id: UUID | None = None) -> UserRecord:
    bootstrap = creator is None
    return UserRecord(
        id=user_id or uuid4(),
        auth_user_id=uuid4(),
        display_name="Bootstrap Admin" if bootstrap else "Second Admin",
        role="admin",
        is_active=True,
        creation_source="bootstrap" if bootstrap else "admin",
        bootstrap_slot=1 if bootstrap else None,
        created_by_user_id=creator,
        created_at=NOW,
        updated_at=NOW,
        deactivated_at=None,
        deactivated_by_user_id=None,
        version=1,
    )


def _event(user: UserRecord) -> AuditEventRecord:
    return AuditEventRecord(
        id=uuid4(),
        occurred_at=NOW,
        actor_type="system",
        actor_id=None,
        action="system.bootstrap_admin",
        entity_type="user",
        entity_id=str(user.id),
        outcome="success",
        request_id=None,
        detail={"authorization_ref": "synthetic-approval"},
    )


def _seed(
    factory: DatabaseUnitOfWorkFactory | FakeIdentityStorage,
) -> tuple[UserRecord, UserRecord]:
    first = _admin(user_id=UUID(int=1))
    second = _admin(creator=first.id, user_id=UUID(int=2))
    with factory.write() as scope:
        scope.acquire_admin_guard()
        scope.users.insert(first)
        scope.users.insert(second)
        scope.audit.append(_event(first))
        scope.commit()
    return first, second


@contextmanager
def _runtime_url(owner_url: str, name: str | None = None) -> Iterator[str]:
    name = name or f"gv_api_test_{secrets.token_hex(6)}"
    password = secrets.token_urlsafe(24)
    with local_connection(owner_url) as conn:
        provision_login(conn, name, password)
    try:
        parsed = parse_database_url(owner_url)
        yield parsed.set(username=name, password=password).render_as_string(hide_password=False)
    finally:
        with local_connection(owner_url) as conn:
            conn.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(name)))


def test_m1_populated_round_trip_and_owned_drift(db_url: str) -> None:
    cfg = make_alembic_config(db_url)
    engine = create_db_engine(db_url)
    postgres = engine.dialect.name == "postgresql"
    scope = "gv." if postgres else ""
    try:
        command.upgrade(cfg, "head")
        first, second = _seed(DatabaseUnitOfWorkFactory(engine))
        with DatabaseUnitOfWorkFactory(engine).read() as reader:
            assert reader.users.get(first.id) == first
            assert reader.users.get(second.id) == second
        if postgres:
            with engine.begin() as conn:
                conn.exec_driver_sql("CREATE SCHEMA auth")
                conn.exec_driver_sql("CREATE TABLE auth.unrelated (id int)")
                conn.exec_driver_sql("CREATE TABLE public.unrelated (id int)")
        command.check(cfg)
        with engine.begin() as conn:
            conn.exec_driver_sql(f"CREATE TABLE {scope}injected_drift (id int)")
        with pytest.raises(CommandError, match="injected_drift"):
            command.check(cfg)
        with engine.begin() as conn:
            conn.exec_driver_sql(f"DROP TABLE {scope}injected_drift")
        command.downgrade(cfg, "0000_baseline")
        inspector = inspect(engine)
        if postgres:
            assert "gv" not in inspector.get_schema_names()
            assert set(inspector.get_table_names(schema="public")) == {
                "alembic_version",
                "unrelated",
            }
        else:
            assert inspector.get_table_names() == ["alembic_version"]
        command.upgrade(cfg, "head")
        command.check(cfg)
        with DatabaseUnitOfWorkFactory(engine).read() as reader:
            assert reader.users.page(PageQuery(10)).items == ()
    finally:
        if postgres:
            with engine.begin() as conn:
                conn.exec_driver_sql("DROP TABLE IF EXISTS public.unrelated")
                conn.exec_driver_sql("DROP TABLE IF EXISTS auth.unrelated")
                conn.exec_driver_sql("DROP SCHEMA IF EXISTS auth")
        command.downgrade(cfg, "base")
        engine.dispose()


def test_m1_users_and_audit_protections(owner_engine: Engine) -> None:
    first, _ = _seed(DatabaseUnitOfWorkFactory(owner_engine))
    postgres = owner_engine.dialect.name == "postgresql"
    schema = "gv" if postgres else None
    prefix = f"{schema}." if schema else ""
    users = f"{prefix}users"
    audit = f"{prefix}audit_events"
    inspector = inspect(owner_engine)
    indexes = inspector.get_indexes("users", schema=schema)
    assert {index["name"] for index in indexes if "duplicates_constraint" not in index} == {
        "ix_users_role_active",
        "ix_users_created_at_id",
    }
    assert {
        constraint["name"]
        for constraint in inspector.get_unique_constraints("users", schema=schema)
    } == {"uq_users_auth_user_id", "uq_users_bootstrap_slot"}
    assert {index["name"] for index in inspector.get_indexes("audit_events", schema=schema)} == {
        "ix_audit_occurred_at",
        "ix_audit_entity",
        "ix_audit_actor",
    }
    creator_fks = inspector.get_foreign_keys("users", schema=schema)
    assert {tuple(fk["constrained_columns"]) for fk in creator_fks} == {
        ("created_by_user_id",),
        ("deactivated_by_user_id",),
    }
    assert all(fk["options"]["ondelete"] == "RESTRICT" for fk in creator_fks)
    with owner_engine.connect() as conn:
        if postgres:
            assert (
                conn.exec_driver_sql(
                    "SELECT data_type FROM information_schema.columns "
                    "WHERE table_schema = 'gv' AND table_name = 'audit_events' "
                    "AND column_name = 'detail_json'"
                ).scalar_one()
                == "jsonb"
            )
        else:
            assert conn.exec_driver_sql("PRAGMA journal_mode").scalar_one() == "wal"
            assert conn.exec_driver_sql("PRAGMA recursive_triggers").scalar_one() == 1
            assert (
                conn.exec_driver_sql(
                    "SELECT created_at FROM users WHERE bootstrap_slot = 1"
                ).scalar_one()
                == "2026-12-04T00:00:00.123456+00:00"
            )

    denied = [
        (f"UPDATE {users} SET id = auth_user_id, version = version + 1", "immutable"),
        (f"UPDATE {users} SET auth_user_id = id, version = version + 1", "immutable"),
        (f"UPDATE {users} SET creation_source = 'recovery', version = version + 1", "immutable"),
        (
            f"UPDATE {users} SET bootstrap_slot = NULL, version = version + 1 "
            "WHERE bootstrap_slot = 1",
            "immutable",
        ),
        (
            f"UPDATE {users} SET created_by_user_id = id, version = version + 1 "
            "WHERE bootstrap_slot = 1",
            "immutable",
        ),
        (
            f"UPDATE {users} SET created_at = '2026-12-03T00:00:00+00:00', version = version + 1",
            "immutable",
        ),
        (f"UPDATE {users} SET display_name = 'Changed'", "increment by one"),
        (f"UPDATE {users} SET version = version + 2", "increment by one"),
        (f"DELETE FROM {users}", "not permitted"),
        (f"UPDATE {audit} SET action = 'user.updated'", "not permitted"),
        (f"DELETE FROM {audit}", "not permitted"),
    ]
    if postgres:
        denied.extend(
            (
                (f"TRUNCATE {audit}", "not permitted"),
                (
                    f"TRUNCATE {users}",
                    # 0002 capture FKs make PostgreSQL refuse before the M1 trigger fires.
                    "not permitted|referenced in a foreign key constraint",
                ),
            )
        )
    else:
        for operation in ("INSERT OR REPLACE", "REPLACE"):
            denied.append(
                (
                    f"{operation} INTO users SELECT * FROM users WHERE bootstrap_slot = 1",
                    "not permitted",
                )
            )
            denied.append(
                (f"{operation} INTO audit_events SELECT * FROM audit_events", "not permitted")
            )

    for statement, error in denied:
        with pytest.raises(DBAPIError, match=error), owner_engine.begin() as conn:
            conn.exec_driver_sql(statement)

    with pytest.raises(StatementError, match="aware datetime"), owner_engine.begin() as conn:
        conn.execute(
            User.__table__.update()
            .where(User.id == first.id)
            .values(updated_at=NOW.replace(tzinfo=None), version=2)
        )
    with owner_engine.connect() as conn:
        assert conn.execute(select(AuditEvent.detail_json)).scalar_one() == {
            "authorization_ref": "synthetic-approval"
        }


def test_m1_check_constraints(owner_engine: Engine) -> None:
    user = asdict(_admin())
    for invalid_fields, expected in (
        ({"display_name": " padded "}, "ck_users_display_name"),
        ({"display_name": "x" * 121}, "ck_users_display_name"),
        ({"role": "unknown"}, "ck_users_role"),
        ({"is_active": False}, "ck_users_is_active"),
        (
            {"creation_source": "unknown", "bootstrap_slot": None, "created_by_user_id": uuid4()},
            "ck_users_creation_source",
        ),
        ({"bootstrap_slot": 2}, "ck_users_bootstrap_slot"),
        ({"bootstrap_slot": None}, "ck_users_bootstrap_source"),
        ({"created_by_user_id": uuid4()}, "ck_users_creator_source"),
        ({"updated_at": NOW - timedelta(seconds=1)}, "ck_users_updated_at"),
        ({"deactivated_by_user_id": uuid4()}, "ck_users_deactivator"),
        ({"version": 0}, "ck_users_version"),
    ):
        with pytest.raises(IntegrityError, match=expected), owner_engine.begin() as conn:
            conn.execute(User.__table__.insert(), user | invalid_fields)

    audit = {
        "id": uuid4(),
        "occurred_at": NOW,
        "actor_type": "system",
        "action": "system.bootstrap_admin",
        "outcome": "success",
    }
    for invalid_fields, expected in (
        ({"actor_type": "unknown"}, "ck_audit_actor_type"),
        ({"actor_id": uuid4()}, "ck_audit_system_actor"),
        ({"action": "x" * 65}, "ck_audit_action_length"),
        ({"entity_type": "user"}, "ck_audit_entity"),
        ({"outcome": "unknown"}, "ck_audit_outcome"),
    ):
        with pytest.raises(IntegrityError, match=expected), owner_engine.begin() as conn:
            conn.execute(AuditEvent.__table__.insert(), audit | invalid_fields)


def _exercise_repository(
    factory: DatabaseUnitOfWorkFactory | FakeIdentityStorage,
) -> None:
    first, second = _seed(factory)
    with factory.read() as scope:
        assert scope.users.bootstrap_exists()
        assert scope.users.by_auth_uid(second.auth_user_id) == second
        assert scope.users.active_admin_versions() == {first.id: 1, second.id: 1}
        first_page = scope.users.page(PageQuery(1, role="admin", is_active=True))
        assert first_page.items == (first,)
        assert first_page.next_after == (NOW, first.id)
        second_page = scope.users.page(PageQuery(1, after=first_page.next_after))
        assert second_page.items == (second,)
        assert second_page.next_after is None

    with factory.write() as scope:
        scope.acquire_admin_guard()
        assert scope.db_decision_time().utcoffset() == timedelta(0)
        for record, constraint in (
            (replace(second, id=uuid4()), "auth_user_id"),
            (replace(first, id=uuid4(), auth_user_id=uuid4()), "bootstrap_slot"),
        ):
            with pytest.raises(UniquenessConflict) as exc_info, scope.savepoint():
                scope.users.insert(record)
            assert exc_info.value.constraint == constraint
            assert scope.users.get(second.id) == second
        inactive = scope.users.update_if_version(
            second.id, 1, UserChanges(is_active=False), LATER, actor_user_id=first.id
        )
        assert inactive == replace(
            second,
            is_active=False,
            deactivated_at=LATER,
            deactivated_by_user_id=first.id,
            updated_at=LATER,
            version=2,
        )
        with pytest.raises(VersionConflict) as exc_info:
            scope.users.update_if_version(
                second.id, 1, UserChanges(display_name="Renamed"), LATER, actor_user_id=first.id
            )
        assert exc_info.value.current_version == 2
        with pytest.raises(RecordNotFound):
            scope.users.update_if_version(
                uuid4(), 1, UserChanges(is_active=True), LATER, actor_user_id=first.id
            )
        assert scope.users.page(PageQuery(10, is_active=False)).items == (inactive,)
        scope.commit()

    with factory.write() as scope:
        scope.acquire_admin_guard()
        reactivated = scope.users.update_if_version(
            second.id, 2, UserChanges(is_active=True), LATER, actor_user_id=first.id
        )
        assert reactivated.deactivated_at is None
        assert reactivated.deactivated_by_user_id is None
        assert reactivated.version == 3
        scope.commit()

    with factory.write() as scope:
        scope.acquire_admin_guard()
        inactive = scope.users.update_if_version(
            second.id, 3, UserChanges(is_active=False), LATER, actor_user_id=None
        )
        assert inactive.deactivated_by_user_id is None
        assert inactive.deactivated_at == LATER
        scope.audit.append(_event(second))
        # An uncommitted scope discards both writes.
    with factory.read() as scope:
        assert scope.users.get(second.id) == reactivated


def test_m1_repository_transactions_and_attribution(owner_engine: Engine) -> None:
    _exercise_repository(DatabaseUnitOfWorkFactory(owner_engine))
    with owner_engine.connect() as conn:
        assert len(conn.execute(select(AuditEvent.id)).all()) == 1


def _exercise_audit_failure(factory: DatabaseUnitOfWorkFactory | FakeIdentityStorage) -> None:
    first, _ = _seed(factory)
    event = _event(first)
    with factory.write() as scope:
        scope.audit.append(event)
        scope.commit()

    with pytest.raises((IntegrityError, ValueError)), factory.write() as scope:
        scope.acquire_admin_guard()
        scope.users.update_if_version(
            first.id, 1, UserChanges(display_name="Renamed"), LATER, actor_user_id=first.id
        )
        scope.audit.append(event)
        scope.commit()

    with factory.read() as scope:
        assert scope.users.get(first.id) == first


def test_m1_failed_success_audit_rolls_back_mutation(owner_engine: Engine) -> None:
    _exercise_audit_failure(DatabaseUnitOfWorkFactory(owner_engine))


def test_fake_repositories_follow_transaction_and_attribution_contract() -> None:
    storage = FakeIdentityStorage(clock=lambda: LATER)
    _exercise_repository(storage)
    assert len(storage.audit_events) == 1
    with storage.write() as scope:
        assert scope.db_decision_time() == LATER


def test_fake_failed_success_audit_rolls_back_mutation() -> None:
    _exercise_audit_failure(FakeIdentityStorage())


def _exercise_incomplete_audit_entity(
    factory: DatabaseUnitOfWorkFactory | FakeIdentityStorage, error: type[Exception]
) -> None:
    first, _ = _seed(factory)
    event = _event(first)
    for incomplete in (replace(event, entity_id=None), replace(event, entity_type=None)):
        with pytest.raises(error, match="ck_audit_entity"), factory.write() as scope:
            scope.acquire_admin_guard()
            scope.users.update_if_version(
                first.id, 1, UserChanges(display_name="Renamed"), LATER, actor_user_id=first.id
            )
            scope.audit.append(incomplete)
            scope.commit()

        with factory.read() as scope:
            assert scope.users.get(first.id) == first


def test_m1_incomplete_audit_entity_rolls_back_mutation(owner_engine: Engine) -> None:
    _exercise_incomplete_audit_entity(DatabaseUnitOfWorkFactory(owner_engine), IntegrityError)
    with owner_engine.connect() as conn:
        assert len(conn.execute(select(AuditEvent.id)).all()) == 1


def test_fake_incomplete_audit_entity_rolls_back_mutation() -> None:
    storage = FakeIdentityStorage()
    _exercise_incomplete_audit_entity(storage, ValueError)
    assert len(storage.audit_events) == 1


def test_m1_admin_guard_serializes_two_writers(owner_engine: Engine) -> None:
    factory = DatabaseUnitOfWorkFactory(owner_engine)
    first, second = _seed(factory)
    started = Event()
    read_admins = Event()

    def second_demotion() -> dict[UUID, int]:
        started.set()
        with factory.write() as scope:
            scope.acquire_admin_guard()
            admins = scope.users.active_admin_versions()
            read_admins.set()
            if len(admins) > 1:
                scope.users.update_if_version(
                    second.id, 1, UserChanges(role="researcher"), LATER, actor_user_id=second.id
                )
                scope.commit()
            return admins

    with ThreadPoolExecutor(max_workers=1) as pool, factory.write() as scope:
        scope.acquire_admin_guard()
        assert scope.users.active_admin_versions() == {first.id: 1, second.id: 1}
        scope.users.update_if_version(
            first.id, 1, UserChanges(role="researcher"), LATER, actor_user_id=first.id
        )
        waiter = pool.submit(second_demotion)
        assert started.wait(3)
        assert not read_admins.wait(0.2)
        scope.commit()

    assert waiter.result() == {second.id: 1}
    with factory.read() as scope:
        assert scope.users.active_admin_versions() == {second.id: 1}


@pytest.mark.postgres
@pytest.mark.parametrize(
    ("db_url", "role"),
    [("postgres", None), ("postgres_non_superuser", "gv_api")],
    indirect=["db_url"],
)
def test_m1_restricted_login_and_runtime_health(migrated_db_url: str, role: str | None) -> None:
    owner = create_db_engine(migrated_db_url)
    try:
        with _runtime_url(migrated_db_url, role) as url:
            runtime = create_db_engine(url)
            try:
                _exercise_repository(DatabaseUnitOfWorkFactory(runtime))
                with runtime.connect() as conn:
                    assert (
                        conn.execute(text("SELECT current_user")).scalar_one()
                        == runtime.url.username
                    )
                    assert (
                        conn.exec_driver_sql(
                            """
                        SELECT count(*) FROM pg_catalog.pg_policies
                        WHERE schemaname = 'gv' AND roles = ARRAY['gv_runtime']::name[]
                        AND policyname IN ('users_rt_select','users_rt_insert','users_rt_update',
                                           'audit_rt_select','audit_rt_insert')
                        """
                        ).scalar_one()
                        == 5
                    )
                for statement in (
                    "CREATE TABLE public.forbidden (id int)",
                    "CREATE TABLE gv.forbidden (id int)",
                    f"SET ROLE {runtime.dialect.identifier_preparer.quote(owner.url.username)}",
                    "ALTER TABLE gv.audit_events DISABLE TRIGGER audit_events_protect_rows",
                    "UPDATE gv.users SET creation_source = 'recovery'",
                    "UPDATE public.alembic_version SET version_num = 'fake'",
                    "DELETE FROM public.alembic_version",
                    "INSERT INTO public.alembic_version VALUES ('fake')",
                    "TRUNCATE public.alembic_version",
                    "UPDATE gv.audit_events SET action = 'user.updated'",
                    "DELETE FROM gv.audit_events",
                    "TRUNCATE gv.audit_events",
                ):
                    with pytest.raises(DBAPIError) as exc_info, runtime.begin() as conn:
                        conn.exec_driver_sql(statement)
                    assert exc_info.value.orig.sqlstate == "42501", statement

                settings = Settings(_env_file=None, env="test", database_url=url)
                with TestClient(create_app(settings)) as client:
                    response = client.get("/v1/health")
                assert response.status_code == 200
                assert response.json()["alembic_current_revision"] == "0005_device_sync"
            finally:
                runtime.dispose()

        with owner.connect() as conn:
            rows = conn.exec_driver_sql(
                """
                SELECT relation.relname, acl.privilege_type FROM pg_catalog.pg_class AS relation
                CROSS JOIN LATERAL pg_catalog.aclexplode(relation.relacl) AS acl
                JOIN pg_catalog.pg_roles AS role ON role.oid = acl.grantee
                WHERE role.rolname = 'gv_runtime'
                AND relation.oid IN ('gv.users'::regclass, 'gv.audit_events'::regclass,
                                     'public.alembic_version'::regclass)
                """
            ).all()
            assert {tuple(row) for row in rows} == {
                ("users", "SELECT"),
                ("users", "INSERT"),
                ("audit_events", "SELECT"),
                ("audit_events", "INSERT"),
                ("alembic_version", "SELECT"),
            }
            columns = conn.exec_driver_sql(
                """
                SELECT column_acl.attname, acl.privilege_type
                FROM pg_catalog.pg_attribute AS column_acl
                CROSS JOIN LATERAL pg_catalog.aclexplode(column_acl.attacl) AS acl
                JOIN pg_catalog.pg_roles AS role ON role.oid = acl.grantee
                WHERE column_acl.attrelid = 'gv.users'::regclass AND role.rolname = 'gv_runtime'
                """
            ).all()
            assert {tuple(row) for row in columns} == {
                (name, "UPDATE")
                for name in (
                    "display_name",
                    "role",
                    "is_active",
                    "updated_at",
                    "deactivated_at",
                    "deactivated_by_user_id",
                    "version",
                )
            }
            assert (
                conn.exec_driver_sql(
                    """
                SELECT count(*) FROM pg_catalog.pg_class
                WHERE oid IN ('gv.users'::regclass, 'gv.audit_events'::regclass) AND relrowsecurity
                """
                ).scalar_one()
                == 2
            )
            assert (
                conn.exec_driver_sql(
                    """
                SELECT count(*) FROM pg_catalog.pg_default_acl AS defaults
                CROSS JOIN LATERAL pg_catalog.aclexplode(defaults.defaclacl) AS acl
                LEFT JOIN pg_catalog.pg_roles AS role ON role.oid = acl.grantee
                WHERE defaults.defaclnamespace = 'gv'::regnamespace
                AND (acl.grantee = 0 OR role.rolname IN ('anon','authenticated','service_role'))
                """
                ).scalar_one()
                == 0
            )
    finally:
        owner.dispose()


@pytest.mark.postgres
def test_m1_two_databases_share_group_across_setup_and_cleanup(
    request: pytest.FixtureRequest,
) -> None:
    session_db: DisposablePostgresDatabase = request.getfixturevalue("_session_postgres_test_db")
    with disposable_postgres_database(session_db.admin_url) as survivor:
        with _runtime_url(survivor.url) as survivor_url:
            runtime = create_db_engine(survivor_url)
            try:
                with disposable_postgres_database(survivor.admin_url) as departing:
                    survivor_cfg = make_alembic_config(survivor.url)
                    departing_cfg = make_alembic_config(departing.url)
                    with _runtime_url(departing.url) as departing_url:
                        # Alembic's env.py uses a process-global EnvironmentContext.
                        # Independent processes exercise real overlapping migrations.
                        with ThreadPoolExecutor(max_workers=2) as pool:
                            list(
                                pool.map(_alembic_upgrade_subprocess, (survivor.url, departing.url))
                            )
                        departing_runtime = create_db_engine(departing_url)
                        try:
                            with departing_runtime.connect() as conn:
                                assert (
                                    conn.exec_driver_sql(
                                        "SELECT version_num FROM public.alembic_version"
                                    ).scalar_one()
                                    == "0005_device_sync"
                                )
                        finally:
                            departing_runtime.dispose()
                        with runtime.connect() as conn:
                            command.downgrade(departing_cfg, "0000_baseline")
                            assert (
                                conn.exec_driver_sql(
                                    "SELECT version_num FROM public.alembic_version"
                                ).scalar_one()
                                == "0005_device_sync"
                            )
                with runtime.connect() as conn:
                    assert conn.exec_driver_sql(
                        "SELECT NOT rolcanlogin FROM pg_catalog.pg_roles "
                        "WHERE rolname = 'gv_runtime'"
                    ).scalar_one()
                command.downgrade(survivor_cfg, "0000_baseline")
                command.upgrade(survivor_cfg, "head")
            finally:
                runtime.dispose()


def _alembic_upgrade_subprocess(url: str) -> None:
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        env={**os.environ, "GV_DATABASE_MIGRATION_URL": url},
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    assert result.returncode == 0, "Disposable PostgreSQL concurrent migration failed."
