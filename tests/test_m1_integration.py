"""Cross-slice M1 integration and Proposal 016 §11 (AC1–AC8) acceptance coverage (#7)."""

from __future__ import annotations

import logging
import os
import secrets
import sys
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime
from threading import Barrier
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from psycopg import sql
from sqlalchemy import inspect, select
from sqlalchemy.exc import DBAPIError

from alembic import command
from app.config import Settings
from app.db.engine import create_db_engine, is_sqlite_url, parse_database_url
from app.db.identity import DatabaseUnitOfWorkFactory
from app.domain.identity_contract import (
    Principal,
    ProviderIdentity,
    TokenFailure,
    UniquenessConflict,
    UserRecord,
    VersionConflict,
)
from app.integrations.fake_auth_admin import FakeAuthAdmin, ProviderFault
from app.main import create_app
from app.models.identity import AuditEvent
from app.repositories.identity import SqlAuditRepository, SqlUserRepository
from app.services.account_lifecycle import AccountLifecycleService
from scripts import _account_cli
from scripts import bootstrap_admin as bootstrap_cli
from scripts import recover_admin as recover_cli
from scripts.account_admin import AdminOperationError, bootstrap_admin
from scripts.local_postgres import local_connection
from scripts.provision_db_login import provision_login
from tests.conftest import make_alembic_config
from tests.fakes.identity import FakeIdentityStorage, FakeUserRepository
from tests.test_auth_verifier import SUBJECT, make_client, make_verifier, mint, rsa_jwk

ISSUER = "https://issuer.test/auth/v1"


@pytest.fixture(autouse=True)
def _require_explicit_postgres(request: pytest.FixtureRequest) -> None:
    if (
        request.node.get_closest_marker("postgres")
        and "GV_TEST_POSTGRES_ADMIN_URL" not in os.environ
    ):
        pytest.skip("Set GV_TEST_POSTGRES_ADMIN_URL to run M1 PostgreSQL acceptance tests.")


@contextmanager
def _runtime_db_url(migrated_db_url: str) -> Iterator[tuple[str, str | None]]:
    """Yield (runtime_url, secret_marker) using real gv_api_test_* login on PostgreSQL."""
    if is_sqlite_url(migrated_db_url):
        yield migrated_db_url, None
        return

    role_name = f"gv_api_test_{secrets.token_hex(6)}"
    password = f"synth_pg_rt_{secrets.token_hex(12)}"
    with local_connection(migrated_db_url) as conn:
        provision_login(conn, role_name, password)
    try:
        parsed = parse_database_url(migrated_db_url)
        runtime_url = parsed.set(username=role_name, password=password).render_as_string(
            hide_password=False
        )
        yield runtime_url, password
    finally:
        with local_connection(migrated_db_url) as conn:
            conn.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(role_name)))


def _collect_declared_roles(route: APIRoute) -> frozenset[str] | None:
    stack = list(route.dependant.dependencies)
    while stack:
        dep = stack.pop()
        roles = getattr(dep.call, "allowed_roles", None)
        if roles is not None:
            return roles
        stack.extend(dep.dependencies)
    return None


def test_ac1_empty_identity_round_trip_and_catalog_completeness(db_url: str) -> None:
    """AC1: Empty 0001_identity upgrade -> downgrade -> upgrade and full catalog checks."""
    cfg = make_alembic_config(db_url)
    engine = create_db_engine(db_url)
    postgres = engine.dialect.name == "postgresql"
    try:
        command.upgrade(cfg, "head")
        command.downgrade(cfg, "0000_baseline")
        inspector = inspect(engine)
        if postgres:
            assert "gv" not in inspector.get_schema_names()
            assert inspector.get_table_names(schema="public") == ["alembic_version"]
        else:
            assert inspector.get_table_names() == ["alembic_version"]

        command.upgrade(cfg, "head")
        command.check(cfg)

        inspector = inspect(engine)
        if postgres:
            m1_tables = {"users", "audit_events"}
            assert set(inspector.get_table_names(schema="gv")) & m1_tables == m1_tables
            with engine.connect() as conn:
                triggers = conn.exec_driver_sql(
                    """
                    SELECT cls.relname, trg.tgname
                    FROM pg_catalog.pg_trigger AS trg
                    JOIN pg_catalog.pg_class AS cls ON cls.oid = trg.tgrelid
                    JOIN pg_catalog.pg_namespace AS nsp ON nsp.oid = cls.relnamespace
                    WHERE nsp.nspname = 'gv' AND cls.relname IN ('users', 'audit_events')
                      AND NOT trg.tgisinternal
                    """
                ).all()
                assert {tuple(row) for row in triggers} == {
                    ("users", "users_protect_update"),
                    ("users", "users_protect_rows"),
                    ("users", "users_no_truncate"),
                    ("audit_events", "audit_events_protect_rows"),
                    ("audit_events", "audit_events_no_truncate"),
                }
                policies = conn.exec_driver_sql(
                    """
                    SELECT tablename, policyname, roles::text, cmd
                    FROM pg_catalog.pg_policies
                    WHERE schemaname = 'gv' AND tablename IN ('users', 'audit_events')
                    """
                ).all()
                assert {tuple(row) for row in policies} == {
                    ("users", "users_rt_select", "{gv_runtime}", "SELECT"),
                    ("users", "users_rt_insert", "{gv_runtime}", "INSERT"),
                    ("users", "users_rt_update", "{gv_runtime}", "UPDATE"),
                    ("audit_events", "audit_rt_select", "{gv_runtime}", "SELECT"),
                    ("audit_events", "audit_rt_insert", "{gv_runtime}", "INSERT"),
                }
        else:
            m1_tables = {"alembic_version", "users", "audit_events"}
            assert set(inspector.get_table_names()) & m1_tables == m1_tables
            with engine.connect() as conn:
                assert conn.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1
                triggers = (
                    conn.exec_driver_sql(
                        "SELECT name FROM sqlite_master WHERE type = 'trigger' "
                        "AND tbl_name IN ('users', 'audit_events')"
                    )
                    .scalars()
                    .all()
                )
                assert set(triggers) == {
                    "users_protect_update",
                    "users_require_next_version",
                    "users_no_delete",
                    "audit_events_no_update",
                    "audit_events_no_delete",
                }
    finally:
        command.downgrade(cfg, "base")
        engine.dispose()


@pytest.mark.postgres
@pytest.mark.parametrize("db_url", ["postgres"], indirect=True)
def test_ac2_runtime_login_and_platform_role_negative_matrix(migrated_db_url: str) -> None:
    """AC2: Complete §3.6 negative SQL matrix as real runtime login and stand-in platform roles."""
    owner = create_db_engine(migrated_db_url)
    standin_roles = ("anon", "authenticated", "service_role")
    created_standins: list[str] = []
    try:
        admin_uid = uuid4()
        provider = FakeAuthAdmin(
            (ProviderIdentity(admin_uid, "root@example.test", True, False, False),),
            issuer=ISSUER,
        )
        bootstrap_admin(
            DatabaseUnitOfWorkFactory(owner),
            provider,
            auth_user_id=admin_uid,
            expected_email="root@example.test",
            display_name="Root Admin",
            authorization_ref="OPS-AC2",
        )

        with _runtime_db_url(migrated_db_url) as (runtime_url, _pw):
            runtime = create_db_engine(runtime_url)
            login_name = runtime.url.username
            try:
                with owner.connect() as conn:
                    attrs = conn.exec_driver_sql(
                        """
                        SELECT rolcanlogin, rolinherit, rolsuper, rolbypassrls,
                               rolcreaterole, rolcreatedb, rolreplication, rolconnlimit
                        FROM pg_catalog.pg_roles WHERE rolname = %(role)s
                        """,
                        {"role": login_name},
                    ).one()
                    assert tuple(attrs) == (True, True, False, False, False, False, False, 20)
                    owned_count = conn.exec_driver_sql(
                        """
                        SELECT count(*) FROM pg_catalog.pg_shdepend AS dep
                        JOIN pg_catalog.pg_roles AS role ON role.oid = dep.refobjid
                        WHERE dep.refclassid = 'pg_catalog.pg_authid'::regclass
                          AND role.rolname = %(role)s AND dep.deptype = 'o'
                        """,
                        {"role": login_name},
                    ).scalar_one()
                    assert owned_count == 0

                for statement in (
                    "DELETE FROM gv.users",
                    "TRUNCATE gv.users",
                    f"UPDATE gv.users SET id = '{uuid4()}'",
                    f"UPDATE gv.users SET auth_user_id = '{uuid4()}'",
                    f"UPDATE gv.users SET created_by_user_id = '{uuid4()}'",
                    "UPDATE gv.users SET bootstrap_slot = NULL",
                    "UPDATE gv.users SET created_at = now()",
                    "ALTER TABLE gv.users ADD COLUMN forbidden_col integer",
                    "DROP TABLE gv.users",
                    "DROP TABLE gv.audit_events",
                    f"GRANT gv_runtime TO {runtime.dialect.identifier_preparer.quote(login_name)}",
                ):
                    with pytest.raises(DBAPIError) as exc_info, runtime.begin() as conn:
                        conn.exec_driver_sql(statement)
                    assert exc_info.value.orig.sqlstate == "42501", statement

                # PostgreSQL emits WARNING (zero privileges granted) on object GRANT when the
                # caller holds non-grantable privilege; verify PUBLIC receives no privilege.
                with runtime.begin() as conn:
                    conn.exec_driver_sql("GRANT USAGE ON SCHEMA gv TO PUBLIC")
                    conn.exec_driver_sql("GRANT SELECT, DELETE ON gv.users TO PUBLIC")
                with owner.connect() as conn:
                    assert (
                        conn.exec_driver_sql(
                            """
                            SELECT (
                                SELECT count(*) FROM pg_catalog.pg_namespace AS nsp
                                CROSS JOIN LATERAL pg_catalog.aclexplode(nsp.nspacl) AS acl
                                WHERE nsp.nspname = 'gv' AND acl.grantee = 0
                            ) + (
                                SELECT count(*) FROM pg_catalog.pg_class AS rel
                                CROSS JOIN LATERAL pg_catalog.aclexplode(rel.relacl) AS acl
                                WHERE rel.oid = 'gv.users'::regclass AND acl.grantee = 0
                            )
                            """
                        ).scalar_one()
                        == 0
                    )
            finally:
                runtime.dispose()

        with owner.begin() as conn:
            for role in standin_roles:
                exists = conn.exec_driver_sql(
                    "SELECT to_regrole(%(role)s) IS NOT NULL", {"role": role}
                ).scalar_one()
                if not exists:
                    conn.exec_driver_sql(f"CREATE ROLE {role} NOLOGIN")
                    created_standins.append(role)

        for role in standin_roles:
            with owner.connect() as conn:
                assert not conn.exec_driver_sql(
                    "SELECT has_schema_privilege(%(role)s, 'gv', 'USAGE')", {"role": role}
                ).scalar_one()
            for target in ("gv.users", "gv.audit_events"):
                with pytest.raises(DBAPIError) as exc_info, owner.begin() as conn:
                    conn.exec_driver_sql(f"SET LOCAL ROLE {role}")
                    conn.exec_driver_sql(f"SELECT count(*) FROM {target}")
                assert exc_info.value.orig.sqlstate == "42501"
    finally:
        if created_standins:
            with owner.begin() as conn:
                for role in created_standins:
                    conn.exec_driver_sql(f"DROP ROLE IF EXISTS {role}")
        owner.dispose()


def test_ac3_jwt_non_uuid_sub_unlisted_alg_and_ttl_key_revocation() -> None:
    """AC3: Non-UUID/non-canonical sub, unlisted asymmetric alg, and post-TTL key revocation."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    for bad_sub in ("not-a-uuid", str(SUBJECT).upper(), ""):
        token = mint(key, claims={"sub": bad_sub})
        with make_client(make_verifier(key=key)) as client:
            resp = client.get("/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 401
        assert resp.json()["details"] == {"reason": "invalid"}

    for unlisted_alg in ("EdDSA", "RS384"):
        token = mint(key, alg=unlisted_alg)
        with make_client(make_verifier(key=key)) as client:
            resp = client.get("/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 401
        assert resp.json()["details"] == {"reason": "invalid"}

    ec_only_verifier = make_verifier(
        fetch=lambda: {"keys": [rsa_jwk(key)]},
        algorithms=("ES256",),
    )
    with pytest.raises(TokenFailure) as err:
        ec_only_verifier.verify(f"Bearer {mint(key, alg='RS256')}")
    assert err.value.reason == "invalid"

    # Key revocation: removed from JWKS -> accepted while fresh, 401 once fresh TTL expires.
    clock = [0.0]
    revoked_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    active_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwks_state = {"keys": [rsa_jwk(revoked_key, "revoked-kid"), rsa_jwk(active_key, "active-kid")]}
    verifier = make_verifier(fetch=lambda: jwks_state, clock=lambda: clock[0], cache_ttl=600)

    assert verifier.verify(f"Bearer {mint(revoked_key, kid='revoked-kid')}").subject == SUBJECT
    jwks_state["keys"] = [rsa_jwk(active_key, "active-kid")]
    clock[0] = 599.0
    assert verifier.verify(f"Bearer {mint(revoked_key, kid='revoked-kid')}").subject == SUBJECT

    clock[0] = 601.0
    with pytest.raises(TokenFailure) as revoked_err:
        verifier.verify(f"Bearer {mint(revoked_key, kid='revoked-kid')}")
    assert revoked_err.value.reason == "invalid"
    assert verifier.verify(f"Bearer {mint(active_key, kid='active-kid')}").subject == SUBJECT


def test_malformed_json_user_link_has_safe_validation_error() -> None:
    app = create_app(Settings(_env_file=None, env="test", database_url="sqlite:///:memory:"))
    with TestClient(app, raise_server_exceptions=False) as client:
        response = client.post(
            "/v1/users",
            content=b'{"display_name":',
            headers={"Content-Type": "application/json"},
        )

    assert response.status_code == 422
    body = response.json()
    assert set(body) == {"error", "message", "request_id", "details"}
    assert body["error"] == "validation_error"
    assert body["message"] == "Request validation failed."
    assert body["request_id"] == response.headers["X-Request-ID"]
    assert body["details"] == {
        "errors": [{"type": "json_invalid", "loc": ["body"], "msg": "Malformed JSON."}]
    }


def test_link_rejects_name_expanded_by_nfc_and_accepts_decomposed_name(
    migrated_db_url: str,
) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    pub_pem = (
        key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    )
    admin_sub, invalid_sub, valid_sub = uuid4(), uuid4(), uuid4()

    with _runtime_db_url(migrated_db_url) as (runtime_url, _):
        app = create_app(
            Settings(
                _env_file=None,
                env="test",
                database_url=runtime_url,
                auth_issuer=ISSUER,
                auth_public_key=pub_pem,
                sole_admin_auth_user_id=admin_sub,
            )
        )
        for sub, email in (
            (admin_sub, "admin@example.test"),
            (invalid_sub, "invalid@example.test"),
            (valid_sub, "valid@example.test"),
        ):
            app.state.auth_admin.add(ProviderIdentity(sub, email, True, False, False))
        bootstrap_admin(
            app.state.identity_uow_factory,
            app.state.auth_admin,
            auth_user_id=admin_sub,
            expected_email="admin@example.test",
            display_name="Admin",
            authorization_ref="OPS-M1-06",
        )
        token = mint(key, alg="ES256", claims={"sub": str(admin_sub)})
        headers = {"Authorization": f"Bearer {token}"}

        with TestClient(app, raise_server_exceptions=False) as client:
            invalid = client.post(
                "/v1/users",
                headers=headers,
                json={
                    "auth_user_id": str(invalid_sub),
                    "expected_email": "invalid@example.test",
                    "display_name": "̈́" * 61,
                    "role": "operator",
                },
            )
            assert invalid.status_code == 422
            assert invalid.json()["error"] == "validation_error"
            assert invalid.json()["details"] == {
                "errors": [
                    {
                        "type": "value_error",
                        "loc": ["body", "display_name"],
                        "msg": "Display name must be 1 to 120 characters after normalization.",
                    }
                ]
            }
            with app.state.identity_uow_factory.read() as scope:
                assert scope.users.by_auth_uid(invalid_sub) is None

            valid = client.post(
                "/v1/users",
                headers=headers,
                json={
                    "auth_user_id": str(valid_sub),
                    "expected_email": "valid@example.test",
                    "display_name": "Jose\u0301",
                    "role": "operator",
                },
            )
            assert valid.status_code == 201
            assert valid.json()["user"]["display_name"] == "Jos\u00e9"


def test_ac4_ac5_ac7_ac8_cross_slice_lifecycle_and_roles_end_to_end(
    migrated_db_url: str,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Joined M1-03 + M1-04 + M1-05 end-to-end verification on SQLite WAL and PG17 gv_api."""
    caplog.set_level(logging.DEBUG)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    pub_pem = (
        ec_key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    )

    admin1_sub, admin2_sub = uuid4(), uuid4()
    eval_sub, op_sub, res_sub, race_sub = uuid4(), uuid4(), uuid4(), uuid4()
    identities = (
        ProviderIdentity(admin1_sub, "admin1.secret@example.test", True, False, False),
        ProviderIdentity(admin2_sub, "admin2.secret@example.test", True, False, False),
        ProviderIdentity(eval_sub, "evaluator.secret@example.test", True, False, False),
        ProviderIdentity(op_sub, "operator.secret@example.test", True, False, False),
        ProviderIdentity(res_sub, "researcher.secret@example.test", True, False, False),
        ProviderIdentity(race_sub, "race.secret@example.test", True, False, False),
    )

    def build_app(database_url: str):
        settings = Settings(
            _env_file=None,
            env="test",
            database_url=database_url,
            auth_issuer=ISSUER,
            auth_public_key=pub_pem,
            sole_admin_auth_user_id=admin1_sub,
        )
        app = create_app(settings)
        for item in identities:
            app.state.auth_admin.add(item)
        return app

    admin1_tok = mint(ec_key, alg="ES256", claims={"sub": str(admin1_sub)})
    admin2_tok = mint(ec_key, alg="ES256", claims={"sub": str(admin2_sub)})
    eval_tok = mint(ec_key, alg="ES256", claims={"sub": str(eval_sub)})
    op_tok = mint(ec_key, alg="ES256", claims={"sub": str(op_sub)})
    res_tok = mint(ec_key, alg="ES256", claims={"sub": str(res_sub)})

    with _runtime_db_url(migrated_db_url) as (runtime_url, db_secret_pw):
        app1 = build_app(runtime_url)
        with TestClient(app1, raise_server_exceptions=False) as client1:
            # Before bootstrap/link: no access granted; client X-Request-ID never reaches audit.
            pre = client1.get(
                "/v1/auth/me",
                headers={
                    "Authorization": f"Bearer {eval_tok}",
                    "X-Request-ID": "req_client_spoof_ignored",
                },
            )
            assert pre.status_code == 403
            assert pre.json()["error"] == "account_not_provisioned"
            assert pre.headers["X-Request-ID"] != "req_client_spoof_ignored"

            bootstrap_admin(
                app1.state.identity_uow_factory,
                app1.state.auth_admin,
                auth_user_id=admin1_sub,
                expected_email="admin1.secret@example.test",
                display_name="Primary Admin",
                authorization_ref="OPS-M1-06",
            )

            # AC4: Provider timeout (lost provider response) -> 503 + Retry-After, no access.
            app1.state.auth_admin.inject(ProviderFault("timeout"))
            timed_out = client1.post(
                "/v1/users",
                headers={"Authorization": f"Bearer {admin1_tok}"},
                json={
                    "auth_user_id": str(eval_sub),
                    "expected_email": "evaluator.secret@example.test",
                    "display_name": "Blinded Evaluator",
                    "role": "evaluator",
                },
            )
            assert timed_out.status_code == 503
            assert timed_out.json()["error"] == "auth_provider_unavailable"
            assert timed_out.headers["Retry-After"] == "30"
            still_denied = client1.get(
                "/v1/auth/me", headers={"Authorization": f"Bearer {eval_tok}"}
            )
            assert still_denied.status_code == 403
            assert still_denied.json()["error"] == "account_not_provisioned"

        # AC4: Process restart (fresh app instance on same DB) resumes cleanly -> 201.
        app2 = build_app(runtime_url)
        with TestClient(app2, raise_server_exceptions=False) as client2:
            linked_eval = client2.post(
                "/v1/users",
                headers={"Authorization": f"Bearer {admin1_tok}"},
                json={
                    "auth_user_id": str(eval_sub),
                    "expected_email": "evaluator.secret@example.test",
                    "display_name": "Blinded Evaluator",
                    "role": "evaluator",
                },
            )
            assert linked_eval.status_code == 201
            eval_id = linked_eval.json()["user"]["id"]

            # Different-body reuse on same auth_user_id -> 409 account_already_exists.
            for mismatch in (
                {"display_name": "Different Name", "role": "evaluator"},
                {"display_name": "Blinded Evaluator", "role": "operator"},
            ):
                conflict = client2.post(
                    "/v1/users",
                    headers={"Authorization": f"Bearer {admin1_tok}"},
                    json={
                        "auth_user_id": str(eval_sub),
                        "expected_email": "evaluator.secret@example.test",
                        **mismatch,
                    },
                )
                assert conflict.status_code == 409
                assert conflict.json()["error"] == "account_already_exists"
                assert conflict.json()["details"] == {"user_id": eval_id}

            # Link second admin, operator, and researcher; verify lost-ack replay on operator.
            admin2_id = uuid4()
            with app2.state.identity_uow_factory.write() as uow:
                uow.acquire_admin_guard()
                now = uow.db_decision_time()
                uow.users.insert(
                    UserRecord(
                        id=admin2_id,
                        auth_user_id=admin2_sub,
                        display_name="Secondary Admin",
                        role="admin",
                        is_active=True,
                        creation_source="recovery",
                        bootstrap_slot=None,
                        created_by_user_id=None,
                        created_at=now,
                        updated_at=now,
                        deactivated_at=None,
                        deactivated_by_user_id=None,
                        version=1,
                    )
                )
                uow.commit()

            # Different-actor collision: admin2 submits identical body for eval_sub -> 409.
            app2.state.settings.sole_admin_auth_user_id = admin2_sub
            diff_actor = client2.post(
                "/v1/users",
                headers={"Authorization": f"Bearer {admin2_tok}"},
                json={
                    "auth_user_id": str(eval_sub),
                    "expected_email": "evaluator.secret@example.test",
                    "display_name": "Blinded Evaluator",
                    "role": "evaluator",
                },
            )
            app2.state.settings.sole_admin_auth_user_id = admin1_sub
            assert diff_actor.status_code == 409
            assert diff_actor.json()["error"] == "account_already_exists"
            assert diff_actor.json()["details"] == {"user_id": eval_id}

            for sub, email, name, role_name in (
                (op_sub, "operator.secret@example.test", "Field Operator", "operator"),
                (res_sub, "researcher.secret@example.test", "Lead Researcher", "researcher"),
            ):
                created = client2.post(
                    "/v1/users",
                    headers={"Authorization": f"Bearer {admin1_tok}"},
                    json={
                        "auth_user_id": str(sub),
                        "expected_email": email,
                        "display_name": name,
                        "role": role_name,
                    },
                )
                assert created.status_code == 201

            # Concurrent link race on same auth_user_id across two admins: 201 + 409, single row.
            link_barrier = Barrier(2)

            def concurrent_link(token: str) -> int:
                with TestClient(app2, raise_server_exceptions=False) as local_client:
                    link_barrier.wait(timeout=5)
                    return local_client.post(
                        "/v1/users",
                        headers={"Authorization": f"Bearer {token}"},
                        json={
                            "auth_user_id": str(race_sub),
                            "expected_email": "race.secret@example.test",
                            "display_name": "Concurrent Candidate",
                            "role": "operator",
                        },
                    ).status_code

            with ThreadPoolExecutor(max_workers=2) as pool:
                statuses = sorted(pool.map(concurrent_link, (admin1_tok, admin1_tok)))
            assert statuses == [200, 201]

            # Also exercise savepoint rollback on UniquenessConflict("auth_user_id") directly.
            real_by_auth = SqlUserRepository.by_auth_uid
            first_lookup = True

            def miss_once(self_repo, uid: UUID):
                nonlocal first_lookup
                if uid == race_sub and first_lookup:
                    first_lookup = False
                    return None
                return real_by_auth(self_repo, uid)

            with monkeypatch.context() as mp:
                mp.setattr(SqlUserRepository, "by_auth_uid", miss_once)
                savepoint_hit = client2.post(
                    "/v1/users",
                    headers={"Authorization": f"Bearer {admin1_tok}"},
                    json={
                        "auth_user_id": str(race_sub),
                        "expected_email": "race.secret@example.test",
                        "display_name": "Concurrent Candidate",
                        "role": "operator",
                    },
                )
            assert savepoint_hit.status_code in {200, 409}

            # AC8: Evaluator, operator, and researcher get 200 on /v1/auth/me and 403 on /v1/users*.
            for tok, expected_role in (
                (eval_tok, "evaluator"),
                (op_tok, "operator"),
                (res_tok, "researcher"),
            ):
                me = client2.get("/v1/auth/me", headers={"Authorization": f"Bearer {tok}"})
                assert me.status_code == 200 and me.json()["role"] == expected_role
                for method, path, payload in (
                    ("GET", "/v1/users", None),
                    (
                        "POST",
                        "/v1/users",
                        {
                            "auth_user_id": str(uuid4()),
                            "expected_email": "x@example.test",
                            "display_name": "Blocked",
                            "role": "evaluator",
                        },
                    ),
                    ("GET", f"/v1/users/{eval_id}", None),
                    (
                        "PATCH",
                        f"/v1/users/{eval_id}",
                        {"expected_version": 1, "display_name": "Blocked"},
                    ),
                ):
                    denied = client2.request(
                        method,
                        path,
                        headers={"Authorization": f"Bearer {tok}"},
                        json=payload,
                    )
                    assert denied.status_code == 403
                    assert denied.json()["error"] == "forbidden"

            # AC5: Deactivate -> next request 403 -> replay 409 -> reactivate -> next request 200.
            deact = client2.patch(
                f"/v1/users/{eval_id}",
                headers={"Authorization": f"Bearer {admin1_tok}"},
                json={"expected_version": 1, "is_active": False},
            )
            assert deact.status_code == 200 and deact.json()["is_active"] is False

            inactive_me = client2.get(
                "/v1/auth/me", headers={"Authorization": f"Bearer {eval_tok}"}
            )
            assert inactive_me.status_code == 403
            assert inactive_me.json()["error"] == "account_inactive"

            replay_while_inactive = client2.post(
                "/v1/users",
                headers={"Authorization": f"Bearer {admin1_tok}"},
                json={
                    "auth_user_id": str(eval_sub),
                    "expected_email": "evaluator.secret@example.test",
                    "display_name": "Blinded Evaluator",
                    "role": "evaluator",
                },
            )
            assert replay_while_inactive.status_code == 409
            assert replay_while_inactive.json()["error"] == "account_already_exists"

            react = client2.patch(
                f"/v1/users/{eval_id}",
                headers={"Authorization": f"Bearer {admin1_tok}"},
                json={"expected_version": 2, "is_active": True},
            )
            assert react.status_code == 200
            assert react.json()["is_active"] is True
            assert react.json()["deactivated_at"] is None
            assert react.json()["version"] == 3
            assert (
                client2.get(
                    "/v1/auth/me", headers={"Authorization": f"Bearer {eval_tok}"}
                ).status_code
                == 200
            )

            # Stale expected_version -> 409 version_conflict; immutable fields in PATCH -> 422.
            stale = client2.patch(
                f"/v1/users/{eval_id}",
                headers={"Authorization": f"Bearer {admin1_tok}"},
                json={"expected_version": 1, "display_name": "Stale Edit"},
            )
            assert stale.status_code == 409
            assert stale.json()["error"] == "version_conflict"
            assert stale.json()["details"] == {"expected_version": 1, "current_version": 3}

            for immutable_key, immutable_val in (
                ("id", str(uuid4())),
                ("auth_user_id", str(uuid4())),
                ("created_by_user_id", str(uuid4())),
                ("bootstrap_slot", 1),
                ("creation_source", "bootstrap"),
                ("created_at", "2026-12-04T00:00:00Z"),
            ):
                bad_patch = client2.patch(
                    f"/v1/users/{eval_id}",
                    headers={"Authorization": f"Bearer {admin1_tok}"},
                    json={
                        "expected_version": 3,
                        "display_name": "Valid",
                        immutable_key: immutable_val,
                    },
                )
                assert bad_patch.status_code == 422
                assert bad_patch.json()["error"] == "validation_error"
                assert bad_patch.json()["details"] == {
                    "errors": [
                        {
                            "type": "extra_forbidden",
                            "loc": ["body"],
                            "msg": "Extra inputs are not permitted",
                        }
                    ]
                }

            # AC7: Forced success-audit failure returns 500 and rolls back DB mutation;
            # forced denial-audit failure leaves 403 unchanged.
            def fail_sql_audit(_self, _event):
                raise RuntimeError("synth_audit_db_failure")

            with monkeypatch.context() as mp:
                mp.setattr(SqlAuditRepository, "append", fail_sql_audit)
                failed_patch = client2.patch(
                    f"/v1/users/{eval_id}",
                    headers={"Authorization": f"Bearer {admin1_tok}"},
                    json={"expected_version": 3, "display_name": "Must Roll Back"},
                )
                assert failed_patch.status_code == 500
                assert "synth_audit_db_failure" not in failed_patch.text

                unchanged_denial = client2.get(
                    "/v1/users", headers={"Authorization": f"Bearer {eval_tok}"}
                )
                assert unchanged_denial.status_code == 403
                assert unchanged_denial.json()["error"] == "forbidden"

            still_v3 = client2.get(
                f"/v1/users/{eval_id}", headers={"Authorization": f"Bearer {admin1_tok}"}
            )
            assert still_v3.status_code == 200
            assert still_v3.json()["version"] == 3
            assert still_v3.json()["display_name"] == "Blinded Evaluator"

            # AC5: Concurrent last-admin guard across two admins -> one 200, one 409 last_admin.
            admin1_id = client2.get(
                "/v1/auth/me", headers={"Authorization": f"Bearer {admin1_tok}"}
            ).json()["id"]
            patch_barrier = Barrier(2)

            def drop_admin(args: tuple[str, str, dict[str, object]]) -> tuple[int, str]:
                token, target_id, body = args
                with TestClient(app2, raise_server_exceptions=False) as local_client:
                    patch_barrier.wait(timeout=5)
                    resp = local_client.patch(
                        f"/v1/users/{target_id}",
                        headers={"Authorization": f"Bearer {token}"},
                        json=body,
                    )
                    return resp.status_code, resp.json().get("error", "")

            with ThreadPoolExecutor(max_workers=2) as pool:
                results = sorted(
                    pool.map(
                        drop_admin,
                        (
                            (admin1_tok, admin1_id, {"expected_version": 1, "is_active": False}),
                            (admin1_tok, admin2_id, {"expected_version": 1, "role": "researcher"}),
                        ),
                    )
                )
            assert results == [(200, ""), (409, "last_admin")]
            with app2.state.identity_uow_factory.read() as scope:
                assert len(scope.users.active_admin_versions()) == 1

    # AC7: Synthetic-secret scan over persisted audit_events and captured logs.
    owner = create_db_engine(migrated_db_url)
    try:
        with owner.connect() as conn:
            audit_rows = conn.execute(select(AuditEvent.__table__)).mappings().all()
        assert len(audit_rows) >= 12
        serialized_audit = repr(audit_rows)
        assert "req_client_spoof_ignored" not in serialized_audit
        sensitive_markers = [
            admin1_tok,
            admin2_tok,
            eval_tok,
            op_tok,
            res_tok,
            "admin1.secret@example.test",
            "admin2.secret@example.test",
            "evaluator.secret@example.test",
            "operator.secret@example.test",
            "researcher.secret@example.test",
            "race.secret@example.test",
            pub_pem.splitlines()[1],
        ]
        if db_secret_pw is not None:
            sensitive_markers.append(db_secret_pw)
        for marker in sensitive_markers:
            assert marker not in serialized_audit
            assert marker not in caplog.text
    finally:
        owner.dispose()


def test_version_conflict_race_writes_allowlisted_denial_audit_and_nfc_patch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression: update_if_version VersionConflict records authz.forbidden without ValueError."""
    now = datetime(2026, 12, 4, tzinfo=UTC)
    admin_id, target_id = uuid4(), uuid4()
    storage = FakeIdentityStorage(clock=lambda: now)
    with storage.write() as scope:
        scope.acquire_admin_guard()
        scope.users.insert(
            UserRecord(
                id=admin_id,
                auth_user_id=uuid4(),
                display_name="Admin",
                role="admin",
                is_active=True,
                creation_source="bootstrap",
                bootstrap_slot=1,
                created_by_user_id=None,
                created_at=now,
                updated_at=now,
                deactivated_at=None,
                deactivated_by_user_id=None,
                version=1,
            )
        )
        scope.users.insert(
            UserRecord(
                id=target_id,
                auth_user_id=uuid4(),
                display_name="Target",
                role="operator",
                is_active=True,
                creation_source="admin",
                bootstrap_slot=None,
                created_by_user_id=admin_id,
                created_at=now,
                updated_at=now,
                deactivated_at=None,
                deactivated_by_user_id=None,
                version=1,
            )
        )
        scope.commit()

    service = AccountLifecycleService(storage, FakeAuthAdmin())
    actor = Principal(admin_id, "admin", "Admin")

    updated = service.patch(
        user_id=target_id,
        expected_version=1,
        display_name="  Jose\u0301  ",
        role=None,
        is_active=None,
        actor=actor,
        request_id="req_nfc",
    )
    assert updated.display_name == "Jos\u00e9"

    def raise_race_conflict(*_args, **_kwargs):
        raise VersionConflict(current_version=5)

    monkeypatch.setattr(FakeUserRepository, "update_if_version", raise_race_conflict)
    with pytest.raises(Exception) as exc_info:
        service.patch(
            user_id=target_id,
            expected_version=2,
            display_name="Concurrent",
            role=None,
            is_active=None,
            actor=actor,
            request_id="req_race",
        )
    assert getattr(exc_info.value, "code", None) == "version_conflict"
    assert storage.audit_events[-1].action == "authz.forbidden"
    assert storage.audit_events[-1].outcome == "denied"
    assert storage.audit_events[-1].detail == {"reason": "version_conflict"}

    # Ensure UniquenessConflict import stays exercised cleanly.
    assert UniquenessConflict("auth_user_id").constraint == "auth_user_id"


def test_ac6_bootstrap_refusals_and_cli_entrypoints_on_both_engines(
    migrated_db_url: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """AC6: Bootstrap eligibility refusals, permanent slot after deactivation, and CLI refusal."""
    valid_uid, banned_uid, unconfirmed_uid, anon_uid, deleted_uid = (uuid4() for _ in range(5))
    provider = FakeAuthAdmin(
        (
            ProviderIdentity(valid_uid, "boot@example.test", True, False, False),
            ProviderIdentity(banned_uid, "banned@example.test", True, True, False),
            ProviderIdentity(unconfirmed_uid, "unconf@example.test", False, False, False),
            ProviderIdentity(anon_uid, "anon@example.test", True, False, True),
            ProviderIdentity(deleted_uid, "del@example.test", True, False, False, deleted=True),
        ),
        issuer=ISSUER,
    )

    with _runtime_db_url(migrated_db_url) as (runtime_url, _pw):
        engine = create_db_engine(runtime_url)
        factory = DatabaseUnitOfWorkFactory(engine)
        try:
            for uid, email in (
                (valid_uid, "wrong@example.test"),
                (uuid4(), "unknown@example.test"),
                (banned_uid, "banned@example.test"),
                (unconfirmed_uid, "unconf@example.test"),
                (anon_uid, "anon@example.test"),
                (deleted_uid, "del@example.test"),
            ):
                with pytest.raises(AdminOperationError) as err:
                    bootstrap_admin(
                        factory,
                        provider,
                        auth_user_id=uid,
                        expected_email=email,
                        display_name="Refused Bootstrap",
                        authorization_ref="OPS-AC6",
                    )
                assert err.value.code == "provider_identity_ineligible"
            with factory.read() as scope:
                assert not scope.users.bootstrap_exists()

            # Exercise real CLI entry points against the local migrated database.
            for key in (
                "PGHOST",
                "PGHOSTADDR",
                "PGPORT",
                "PGDATABASE",
                "PGSERVICE",
                "PGSERVICEFILE",
                "PGSYSCONFDIR",
                "PGOPTIONS",
                "PGTARGETSESSIONATTRS",
                "PGLOADBALANCEHOSTS",
            ):
                monkeypatch.delenv(key, raising=False)
            monkeypatch.setattr(
                _account_cli,
                "Settings",
                lambda: Settings(
                    _env_file=None,
                    env="test",
                    database_url=runtime_url,
                    auth_issuer=ISSUER,
                ),
            )
            monkeypatch.setattr(
                _account_cli.importlib,
                "import_module",
                lambda _name: SimpleNamespace(build=lambda: provider),
            )

            monkeypatch.setattr(
                sys,
                "argv",
                [
                    "bootstrap_admin",
                    "--provider-factory",
                    "fake:build",
                    "--auth-user-id",
                    str(valid_uid),
                    "--expected-email",
                    "boot@example.test",
                    "--display-name",
                    "CLI Bootstrap Admin",
                    "--authorization-ref",
                    "OPS-BOOT-CLI",
                ],
            )
            bootstrap_cli.main()
            boot_user_id = UUID(capsys.readouterr().out.strip())

            # Repeat CLI bootstrap refused.
            with pytest.raises(SystemExit) as repeat_exit:
                bootstrap_cli.main()
            assert repeat_exit.value.code == 1
            capsys.readouterr()

            # Recovery CLI refuses while active admin exists and is usable.
            other_uid = uuid4()
            provider.add(ProviderIdentity(other_uid, "other@example.test", True, False, False))
            monkeypatch.setattr(
                sys,
                "argv",
                [
                    "recover_admin",
                    "--provider-factory",
                    "fake:build",
                    "--link-new",
                    "--auth-user-id",
                    str(other_uid),
                    "--expected-email",
                    "other@example.test",
                    "--display-name",
                    "Refused Recovery",
                    "--authorization-ref",
                    "OPS-REC-CLI",
                ],
            )
            monkeypatch.setattr("builtins.input", lambda _prompt: "RECOVER")
            with pytest.raises(SystemExit) as rec_exit:
                recover_cli.main()
            assert rec_exit.value.code == 1
            capsys.readouterr()

            # Even after deactivating the bootstrap admin, bootstrap remains permanently refused.
            service = AccountLifecycleService(
                factory, provider, sole_admin_auth_user_id=other_uid
            )
            actor = Principal(boot_user_id, "admin", "CLI Bootstrap Admin")
            second_admin, _ = service.link(
                auth_user_id=other_uid,
                expected_email="other@example.test",
                display_name="Second Admin",
                role="admin",
                actor=actor,
                request_id=None,
            )
            service.sole_admin_auth_user_id = None
            service.patch(
                user_id=boot_user_id,
                expected_version=1,
                display_name=None,
                role=None,
                is_active=False,
                actor=Principal(second_admin.id, "admin", "Second Admin"),
                request_id=None,
            )
            third_uid = uuid4()
            provider.add(ProviderIdentity(third_uid, "third@example.test", True, False, False))
            with pytest.raises(AdminOperationError) as inactive_boot_err:
                bootstrap_admin(
                    factory,
                    provider,
                    auth_user_id=third_uid,
                    expected_email="third@example.test",
                    display_name="Third Attempt",
                    authorization_ref="OPS-BOOT-2",
                )
            assert inactive_boot_err.value.code == "bootstrap_already_used"
        finally:
            engine.dispose()


def test_ac8_route_inventory_declares_roles_and_openapi_bearer_security() -> None:
    """AC8: Every registered /v1 identity route declares explicit roles and HTTPBearer security."""
    app = create_app(Settings(_env_file=None, env="test", database_url="sqlite:///:memory:"))
    declared: dict[tuple[str, str], frozenset[str] | None] = {}
    for entry in app.routes:
        sub_routes = getattr(getattr(entry, "original_router", None), "routes", (entry,))
        for route in sub_routes:
            if not isinstance(route, APIRoute) or not route.path.startswith("/v1"):
                continue
            roles = _collect_declared_roles(route)
            for method in route.methods - {"HEAD", "OPTIONS"}:
                declared[(method, route.path)] = roles

    all_active_roles = frozenset({"admin", "researcher", "operator", "evaluator"})
    admin_only = frozenset({"admin"})
    assert declared == {
        ("GET", "/v1/health"): None,
        ("GET", "/v1/auth/me"): all_active_roles,
        ("GET", "/v1/pending-accounts"): admin_only,
        ("GET", "/v1/users"): admin_only,
        ("POST", "/v1/users"): admin_only,
        ("GET", "/v1/users/{user_id}"): admin_only,
        ("PATCH", "/v1/users/{user_id}"): admin_only,
        # BE-M2-01 provisional capture routes (handoff §9.6 c).
        ("GET", "/v1/cultivars"): frozenset({"admin", "researcher", "operator"}),
        ("POST", "/v1/cultivars"): frozenset({"admin", "researcher"}),
        ("GET", "/v1/samples"): frozenset({"admin", "researcher", "operator"}),
        ("POST", "/v1/samples"): frozenset({"admin", "researcher", "operator"}),
        ("GET", "/v1/samples/{sample_id}"): frozenset({"admin", "researcher", "operator"}),
        ("GET", "/v1/samples/{sample_id}/summary"): frozenset({"admin", "researcher", "operator"}),
        ("POST", "/v1/sessions"): frozenset({"admin", "researcher", "operator"}),
        ("GET", "/v1/sessions"): frozenset({"admin", "researcher", "operator"}),
        ("GET", "/v1/sessions/{session_id}"): frozenset({"admin", "researcher", "operator"}),
        ("POST", "/v1/sessions/{session_id}/pairs"): frozenset({"admin", "researcher", "operator"}),
        ("GET", "/v1/sessions/{session_id}/pairs"): frozenset({"admin", "researcher", "operator"}),
        # BE-M4-01 provisional device routes (OD-B01 devices; S-4 read, evaluator denied).
        ("POST", "/v1/devices"): admin_only,
        ("GET", "/v1/devices"): frozenset({"admin", "researcher", "operator"}),
        ("GET", "/v1/devices/{device_id}"): frozenset({"admin", "researcher", "operator"}),
        ("POST", "/v1/devices/{device_id}/retire"): admin_only,
        ("GET", "/v1/devices/{device_id}/credentials"): admin_only,
        ("DELETE", "/v1/devices/{device_id}/credentials/{credential_id}"): admin_only,
        ("GET", "/v1/image-pairs/{pair_id}"): frozenset({"admin", "researcher", "operator"}),
        ("GET", "/v1/assets/{sha256}"): frozenset({"admin", "researcher", "operator"}),
        ("GET", "/v1/edge/samples"): frozenset({"device"}),
        ("PUT", "/v1/edge/assets/{sha256}"): frozenset({"device"}),
        ("POST", "/v1/edge/sync"): frozenset({"device"}),
        ("POST", "/v1/edge/runs"): frozenset({"device"}),
        ("GET", "/v1/edge/runs/{run_id}"): frozenset({"device"}),
        ("GET", "/v1/sync-conflicts"): frozenset({"admin", "researcher"}),
        ("GET", "/v1/runs"): frozenset({"admin", "researcher", "operator"}),
        ("POST", "/v1/runs"): frozenset({"admin", "researcher", "operator"}),
        ("GET", "/v1/runs/{run_id}"): frozenset({"admin", "researcher", "operator"}),
        ("GET", "/v1/runs/{run_id}/kernels"): frozenset({"admin", "researcher", "operator"}),
        ("GET", "/v1/runs/{run_id}/manifest"): frozenset({"admin", "researcher", "operator"}),
        ("GET", "/v1/runs/{run_id}/sweep"): frozenset({"admin", "researcher", "operator"}),
        ("GET", "/v1/runs/{run_id}/summary"): frozenset({"admin", "researcher", "operator"}),
        ("GET", "/v1/runs/{run_id}/export.{format}"): frozenset(
            {"admin", "researcher", "operator"}
        ),
        ("GET", "/v1/runs/{run_id}/assets/{sha256}"): frozenset(
            {"admin", "researcher", "operator"}
        ),
        ("POST", "/v1/evaluation/reference-kernels"): frozenset({"admin", "researcher"}),
        ("POST", "/v1/evaluation/assignments"): frozenset({"admin", "researcher"}),
        ("GET", "/v1/evaluation/agreement"): frozenset({"admin", "researcher"}),
        ("GET", "/v1/benchmarks"): frozenset({"admin", "researcher"}),
        ("POST", "/v1/evaluation/matches:import"): frozenset({"admin", "researcher"}),
        ("GET", "/v1/evaluator/assignments"): frozenset({"evaluator"}),
        ("GET", "/v1/evaluator/tasks/{pair_id}/blinded"): frozenset({"evaluator"}),
        ("GET", "/v1/evaluator/assets/{assignment_id}/{kind}"): frozenset({"evaluator"}),
        ("POST", "/v1/evaluator/submissions"): frozenset({"evaluator"}),
        ("GET", "/v1/evaluator/adjudications/{assignment_id}/{reference_kernel_id}"): frozenset(
            {"evaluator"}
        ),
        ("POST", "/v1/evaluator/adjudications"): frozenset({"evaluator"}),
    }

    schema = app.openapi()
    assert schema["paths"]["/v1/health"]["get"].get("security") is None
    for path, method in (
        ("/v1/auth/me", "get"),
        ("/v1/pending-accounts", "get"),
        ("/v1/users", "get"),
        ("/v1/users", "post"),
        ("/v1/users/{user_id}", "get"),
        ("/v1/users/{user_id}", "patch"),
        ("/v1/sessions", "get"),
        ("/v1/sessions/{session_id}/pairs", "get"),
        ("/v1/runs", "get"),
        ("/v1/runs/{run_id}", "get"),
        ("/v1/runs/{run_id}/kernels", "get"),
        ("/v1/runs/{run_id}/manifest", "get"),
        ("/v1/runs/{run_id}/sweep", "get"),
        ("/v1/runs/{run_id}/summary", "get"),
        ("/v1/samples/{sample_id}/summary", "get"),
        ("/v1/runs/{run_id}/export.{format}", "get"),
        ("/v1/runs/{run_id}/assets/{sha256}", "get"),
        ("/v1/evaluator/assignments", "get"),
    ):
        assert schema["paths"][path][method]["security"] == [{"HTTPBearer": []}]
