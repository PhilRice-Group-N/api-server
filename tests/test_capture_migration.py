"""M2 migration catalog, reversibility, and M1 preservation on both engines."""

from __future__ import annotations

from uuid import uuid4

import pytest
from alembic.util import CommandError
from sqlalchemy import inspect, text

from alembic import command
from app.db.engine import create_db_engine
from app.models.identity import AuditEvent, User
from tests.capture_support import (
    NOW,
    seed_asset,
    seed_cultivar,
    seed_device,
    seed_pair,
    seed_sample,
    seed_session,
    seed_users,
)
from tests.conftest import make_alembic_config

pytest_plugins = ("tests.capture_support",)

CAPTURE_TABLES = {
    "devices",
    "cultivars",
    "samples",
    "assets",
    "capture_sessions",
    "image_pairs",
}

COLUMNS = {
    "devices": {
        "id": False,
        "display_name": False,
        "hardware_profile": False,
        "hal_mode": False,
        "status": False,
        "registered_by_user_id": False,
        "created_at": False,
        "last_seen_at": True,
        "retired_at": True,
    },
    "cultivars": {
        "id": False,
        "nsic_code": False,
        "common_name": True,
        "grain_type": True,
        "created_at": False,
    },
    "samples": {
        "id": False,
        "sample_code": False,
        "cultivar_id": True,
        "is_pilot": False,
        "provenance_note": True,
        "created_by_user_id": False,
        "created_at": False,
        "archived_at": True,
    },
    "assets": {
        "sha256": False,
        "first_registered_role": False,
        "media_type": False,
        "byte_size": False,
        "width_px": True,
        "height_px": True,
        "storage_backend": False,
        "created_at": False,
        "purged_at": True,
    },
    "capture_sessions": {
        "id": False,
        "sample_id": False,
        "device_id": True,
        "capture_source": False,
        "operator_user_id": True,
        "created_by_user_id": True,
        "created_by_device_id": True,
        "started_at": False,
        "notes": True,
        "created_at": False,
    },
    "image_pairs": {
        "id": False,
        "session_id": False,
        "frame_index": False,
        "rgb_sha256": False,
        "nir_sha256": True,
        "width_px": False,
        "height_px": False,
        "captured_at": True,
        "pairing_method": False,
        "camera_telemetry_json": True,
        "qc_status": False,
        "qc_report_json": True,
        "source_manifest_sha256": True,
        "ingested_via": False,
        "ingested_by_user_id": True,
        "ingested_by_device_id": True,
        "created_at": False,
    },
}

CHECKS = {
    "devices": {"ck_devices_hal_mode", "ck_devices_status"},
    "cultivars": set(),
    "samples": {"ck_samples_pilot_cultivar"},
    "assets": {
        "ck_assets_sha256",
        "ck_assets_byte_size",
        "ck_assets_width_px",
        "ck_assets_height_px",
        "ck_assets_storage_backend",
    },
    "capture_sessions": {
        "ck_capture_sessions_capture_source",
        "ck_capture_sessions_device_required",
        "ck_capture_sessions_one_creator",
        "ck_capture_sessions_device_creator",
    },
    "image_pairs": {
        "ck_image_pairs_frame_index",
        "ck_image_pairs_rgb_sha256",
        "ck_image_pairs_nir_sha256",
        "ck_image_pairs_source_manifest_sha256",
        "ck_image_pairs_distinct_nir",
        "ck_image_pairs_pairing_method",
        "ck_image_pairs_qc_status",
        "ck_image_pairs_ingested_via",
        "ck_image_pairs_ingest_attribution",
    },
}
INDEXES = {
    "devices": set(),
    "cultivars": set(),
    "samples": set(),
    "assets": set(),
    "capture_sessions": {"ix_capture_sessions_sample_id", "ix_capture_sessions_device_started"},
    "image_pairs": {"ix_image_pairs_rgb_sha256", "ix_image_pairs_session_id"},
}
UNIQUES = {
    "devices": set(),
    "cultivars": {"uq_cultivars_nsic_code"},
    "samples": {"uq_samples_sample_code"},
    "assets": set(),
    "capture_sessions": set(),
    "image_pairs": {"uq_image_pairs_session_frame"},
}
FOREIGN_KEYS = {
    "devices": {("registered_by_user_id", "users", "id")},
    "cultivars": set(),
    "samples": {("cultivar_id", "cultivars", "id"), ("created_by_user_id", "users", "id")},
    "assets": set(),
    "capture_sessions": {
        ("sample_id", "samples", "id"),
        ("device_id", "devices", "id"),
        ("operator_user_id", "users", "id"),
        ("created_by_user_id", "users", "id"),
        ("created_by_device_id", "devices", "id"),
    },
    "image_pairs": {
        ("session_id", "capture_sessions", "id"),
        ("rgb_sha256", "assets", "sha256"),
        ("nir_sha256", "assets", "sha256"),
        ("source_manifest_sha256", "assets", "sha256"),
        ("ingested_by_user_id", "users", "id"),
        ("ingested_by_device_id", "devices", "id"),
    },
}
PG_TRIGGERS = {
    (table, f"{table}_{suffix}")
    for table in ("devices", "samples", "assets", "capture_sessions", "image_pairs")
    for suffix in ("protect_update", "protect_rows", "no_truncate")
} | {("devices", "devices_retire_once")}  # added by 0005_device_sync
SQLITE_TRIGGERS = {
    "devices_protect_update",
    "devices_no_delete",
    "samples_protect_update",
    "samples_protect_archive",
    "samples_protect_cultivar",
    "samples_no_delete",
    "assets_protect_update",
    "assets_protect_purge",
    "assets_no_delete",
    "capture_sessions_no_update",
    "capture_sessions_no_delete",
    "image_pairs_no_update",
    "image_pairs_no_delete",
    "devices_retire_once",  # added by 0005_device_sync
}


def _m1_catalog(engine) -> dict[str, object]:
    postgres = engine.dialect.name == "postgresql"
    schema = "gv" if postgres else None
    inspector = inspect(engine)
    catalog: dict[str, object] = {}
    for table in ("users", "audit_events"):
        catalog[table] = (
            tuple(sorted(c["name"] for c in inspector.get_columns(table, schema=schema))),
            tuple(sorted(i["name"] for i in inspector.get_indexes(table, schema=schema))),
            tuple(sorted(c["name"] for c in inspector.get_check_constraints(table, schema=schema))),
            tuple(
                sorted(c["name"] for c in inspector.get_unique_constraints(table, schema=schema))
            ),
            tuple(
                sorted(
                    (
                        fk["name"] or "",
                        tuple(fk["constrained_columns"]),
                        fk["referred_table"],
                        tuple(fk["referred_columns"]),
                        fk["options"]["ondelete"],
                    )
                    for fk in inspector.get_foreign_keys(table, schema=schema)
                )
            ),
        )
    with engine.connect() as conn:
        if postgres:
            catalog["triggers"] = tuple(
                sorted(
                    conn.exec_driver_sql(
                        "SELECT c.relname, t.tgname FROM pg_trigger t "
                        "JOIN pg_class c ON c.oid=t.tgrelid "
                        "JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='gv' "
                        "AND c.relname IN ('users','audit_events') AND NOT t.tgisinternal"
                    ).all()
                )
            )
            catalog["policies"] = tuple(
                sorted(
                    conn.exec_driver_sql(
                        "SELECT tablename, policyname, cmd FROM pg_policies WHERE schemaname='gv' "
                        "AND tablename IN ('users','audit_events')"
                    ).all()
                )
            )
        else:
            catalog["triggers"] = tuple(
                sorted(
                    conn.exec_driver_sql(
                        "SELECT tbl_name, name FROM sqlite_master WHERE type='trigger' "
                        "AND tbl_name IN ('users','audit_events')"
                    ).all()
                )
            )
    return catalog


def test_capture_round_trip_and_owned_drift(db_url: str) -> None:
    cfg = make_alembic_config(db_url)
    engine = create_db_engine(db_url)
    try:
        command.upgrade(cfg, "0000_baseline")
        command.upgrade(cfg, "head")
        command.downgrade(cfg, "0001_identity")
        command.upgrade(cfg, "head")
        command.check(cfg)
        prefix = "gv." if engine.dialect.name == "postgresql" else ""
        with engine.begin() as conn:
            conn.exec_driver_sql(f"CREATE TABLE {prefix}injected_drift (id int)")
        with pytest.raises(CommandError, match="injected_drift"):
            command.check(cfg)
        with engine.begin() as conn:
            conn.exec_driver_sql(f"DROP TABLE {prefix}injected_drift")
    finally:
        command.downgrade(cfg, "base")
        engine.dispose()


def test_m1_catalog_and_rows_survive_capture_round_trip(db_url: str) -> None:
    cfg = make_alembic_config(db_url)
    command.upgrade(cfg, "0001_identity")
    engine = create_db_engine(db_url)
    try:
        users = seed_users(engine)
        event_id = uuid4()
        with engine.begin() as conn:
            conn.execute(
                AuditEvent.__table__.insert().values(
                    id=event_id,
                    occurred_at=NOW,
                    actor_type="user",
                    actor_id=users["admin"],
                    action="authz.forbidden",
                    entity_type=None,
                    entity_id=None,
                    outcome="denied",
                    request_id=None,
                    detail_json={},
                )
            )
        before_catalog = _m1_catalog(engine)
        with engine.connect() as conn:
            before_users = conn.execute(User.__table__.select().order_by(User.id)).mappings().all()
            before_audit = conn.execute(AuditEvent.__table__.select()).mappings().all()
        command.upgrade(cfg, "head")
        command.downgrade(cfg, "0001_identity")
        assert _m1_catalog(engine) == before_catalog
        with engine.connect() as conn:
            assert (
                conn.execute(User.__table__.select().order_by(User.id)).mappings().all()
                == before_users
            )
            assert conn.execute(AuditEvent.__table__.select()).mappings().all() == before_audit
    finally:
        command.downgrade(cfg, "base")
        engine.dispose()


def test_populated_capture_downgrade_and_reupgrade(db_url: str) -> None:
    cfg = make_alembic_config(db_url)
    command.upgrade(cfg, "head")
    engine = create_db_engine(db_url)
    try:
        users = seed_users(engine)
        cultivar = seed_cultivar(engine)
        device = seed_device(engine, users["admin"])
        sample = seed_sample(engine, users["admin"], cultivar_id=cultivar)
        session = seed_session(engine, sample, user_id=users["admin"], device_id=device)
        seed_asset(engine)
        seed_pair(engine, session, user_id=users["admin"])
        command.downgrade(cfg, "0001_identity")
        schema = "gv" if engine.dialect.name == "postgresql" else None
        assert not CAPTURE_TABLES.intersection(inspect(engine).get_table_names(schema=schema))
        command.upgrade(cfg, "head")
        command.check(cfg)
    finally:
        command.downgrade(cfg, "base")
        engine.dispose()


def test_exact_capture_catalog_and_policies(owner_engine) -> None:
    engine = owner_engine
    postgres = engine.dialect.name == "postgresql"
    schema = "gv" if postgres else None
    inspector = inspect(engine)
    assert set(inspector.get_table_names(schema=schema)) == (
        CAPTURE_TABLES
        | {
            "users",
            "audit_events",
            "calibration_profiles",
            "model_artifacts",
            "job_queue",
            "job_attempts",
            "analysis_runs",
            "predicted_instances",
            "kernel_measurements",
            "run_seals",
            "device_credentials",
            "sync_inbox",
            "sync_conflicts",
            "evaluators",
            "evaluator_assignments",
            "reference_kernels",
            "evaluator_submissions",
            "adjudications",
            "adjudication_inputs",
            "instance_reference_matches",
            "dataset_versions",
            "evaluation_reports",
            "evaluation_metrics",
        }
        | (set() if postgres else {"alembic_version"})
    )
    for table in CAPTURE_TABLES:
        columns = inspector.get_columns(table, schema=schema)
        assert {item["name"]: item["nullable"] for item in columns} == COLUMNS[table], table
        time_columns = {name for name in COLUMNS[table] if name.endswith("_at")}
        if table == "capture_sessions":
            time_columns.add("started_at")
        if table == "image_pairs":
            time_columns.add("captured_at")
        for column in columns:
            if column["name"] in time_columns:
                assert (
                    (str(column["type"]).upper() == "TEXT")
                    if not postgres
                    else (column["type"].timezone is True)
                )
            if column["name"] in {"sha256", "rgb_sha256", "nir_sha256", "source_manifest_sha256"}:
                assert column["type"].length == 64
        indexes = {
            item["name"]
            for item in inspector.get_indexes(table, schema=schema)
            if "duplicates_constraint" not in item
        }
        assert indexes == INDEXES[table], table
        assert {
            item["name"] for item in inspector.get_unique_constraints(table, schema=schema)
        } == UNIQUES[table], table
        expected_checks = CHECKS[table] | (
            {"ck_samples_is_pilot"} if not postgres and table == "samples" else set()
        )
        assert {
            item["name"] for item in inspector.get_check_constraints(table, schema=schema)
        } == expected_checks, table
        fks = inspector.get_foreign_keys(table, schema=schema)
        assert {
            (item["constrained_columns"][0], item["referred_table"], item["referred_columns"][0])
            for item in fks
        } == FOREIGN_KEYS[table], table
        assert all(item["options"]["ondelete"] == "RESTRICT" for item in fks), table
        if postgres:
            assert {item["name"] for item in fks} == {
                f"{table}_{column}_fkey" for column, _, _ in FOREIGN_KEYS[table]
            }
        else:
            assert all(item["name"] is None for item in fks)
    with engine.connect() as conn:
        if postgres:
            triggers = set(
                conn.exec_driver_sql(
                    "SELECT c.relname, t.tgname FROM pg_trigger t "
                    "JOIN pg_class c ON c.oid=t.tgrelid "
                    "JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='gv' "
                    "AND c.relname IN "
                    "('devices','cultivars','samples','assets','capture_sessions','image_pairs') "
                    "AND NOT t.tgisinternal"
                ).all()
            )
            assert triggers == PG_TRIGGERS
            policies = set(
                conn.exec_driver_sql(
                    "SELECT tablename, policyname, cmd, roles::text FROM pg_policies "
                    "WHERE schemaname='gv' AND tablename IN "
                    "('devices','cultivars','samples','assets','capture_sessions','image_pairs')"
                ).all()
            )
            expected = {
                (table, f"{prefix}_rt_select", "SELECT", "{gv_runtime}")
                for table, prefix in (
                    ("devices", "devices"),
                    ("cultivars", "cultivars"),
                    ("samples", "samples"),
                    ("assets", "assets"),
                    ("capture_sessions", "sessions"),
                    ("image_pairs", "pairs"),
                )
            }
            expected |= {
                (table, f"{prefix}_rt_insert", "INSERT", "{gv_runtime}")
                for table, prefix in (
                    ("cultivars", "cultivars"),
                    ("samples", "samples"),
                    ("assets", "assets"),
                    ("capture_sessions", "sessions"),
                    ("image_pairs", "pairs"),
                )
            }
            # 0005_device_sync: devices registration and status/retirement/last-seen updates.
            expected |= {
                ("devices", "devices_rt_insert", "INSERT", "{gv_runtime}"),
                ("devices", "devices_rt_update", "UPDATE", "{gv_runtime}"),
            }
            assert policies == expected
            assert (
                set(
                    conn.exec_driver_sql(
                        "SELECT relname FROM pg_class c "
                        "JOIN pg_namespace n ON n.oid=c.relnamespace "
                        "WHERE n.nspname='gv' AND c.relrowsecurity"
                    ).scalars()
                )
                >= CAPTURE_TABLES
            )
            assert set(
                conn.exec_driver_sql(
                    "SELECT table_name, column_name FROM information_schema.columns "
                    "WHERE table_schema='gv' AND table_name='image_pairs' AND data_type='jsonb'"
                ).all()
            ) == {("image_pairs", "camera_telemetry_json"), ("image_pairs", "qc_report_json")}
        else:
            triggers = set(
                conn.exec_driver_sql(
                    "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name IN "
                    "('devices','cultivars','samples','assets','capture_sessions','image_pairs')"
                ).scalars()
            )
            assert triggers == SQLITE_TRIGGERS


def test_platform_default_privileges_are_revoked_on_capture_objects(db_url: str) -> None:
    """Preexisting platform roles receive no inherited access to M2 objects."""
    engine = create_db_engine(db_url)
    cfg = make_alembic_config(db_url)
    if engine.dialect.name != "postgresql":
        try:
            command.upgrade(cfg, "head")
            with engine.connect() as conn:
                assert conn.exec_driver_sql("PRAGMA recursive_triggers").scalar_one() == 1
        finally:
            command.downgrade(cfg, "base")
            engine.dispose()
        return

    roles = ("anon", "authenticated", "service_role")
    created: list[str] = []
    command.upgrade(cfg, "0000_baseline")
    try:
        with engine.begin() as conn:
            for role in roles:
                if (
                    conn.execute(text("SELECT to_regrole(:role)"), {"role": role}).scalar_one()
                    is None
                ):
                    conn.exec_driver_sql(f"CREATE ROLE {role} NOLOGIN")
                    created.append(role)
            for object_type in ("SCHEMAS", "TABLES", "FUNCTIONS"):
                conn.exec_driver_sql(
                    f"ALTER DEFAULT PRIVILEGES GRANT ALL ON {object_type} "
                    "TO anon, authenticated, service_role"
                )
        command.upgrade(cfg, "head")
        with engine.connect() as conn:
            for role in roles:
                for table in CAPTURE_TABLES:
                    assert not conn.execute(
                        text("SELECT has_table_privilege(:role, :table, 'SELECT')"),
                        {"role": role, "table": f"gv.{table}"},
                    ).scalar_one()
                for table in ("devices", "samples", "assets"):
                    assert not conn.execute(
                        text("SELECT has_function_privilege(:role, :fn, 'EXECUTE')"),
                        {"role": role, "fn": f"gv.protect_{table}_update()"},
                    ).scalar_one()
    finally:
        command.downgrade(cfg, "base")
        with engine.begin() as conn:
            for object_type in ("SCHEMAS", "TABLES", "FUNCTIONS"):
                conn.exec_driver_sql(
                    f"ALTER DEFAULT PRIVILEGES REVOKE ALL ON {object_type} "
                    "FROM anon, authenticated, service_role"
                )
            for role in created:
                conn.exec_driver_sql(f"DROP ROLE {role}")
        engine.dispose()
