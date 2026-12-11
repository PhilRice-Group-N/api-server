"""Device schema and write-once guards on both supported engines."""

from __future__ import annotations

from uuid import uuid4

import pytest
from alembic.script import ScriptDirectory
from sqlalchemy import inspect, text
from sqlalchemy.exc import DBAPIError

from alembic import command
from app.db.engine import create_db_engine
from app.models.capture import Device
from app.models.devices import DeviceCredential, SyncConflict, SyncInbox
from tests.capture_support import NOW, seed_device, seed_users
from tests.conftest import make_alembic_config

pytest_plugins = ("tests.capture_support",)


def test_device_revision_round_trip(db_url: str) -> None:
    cfg = make_alembic_config(db_url)
    engine = create_db_engine(db_url)
    schema = "gv" if engine.dialect.name == "postgresql" else None
    try:
        command.upgrade(cfg, "0005_device_sync")
        assert "device_credentials" in inspect(engine).get_table_names(schema=schema)
        command.downgrade(cfg, "0004_results")
        assert "device_credentials" not in inspect(engine).get_table_names(schema=schema)
        command.upgrade(cfg, "0005_device_sync")
        assert "device_credentials" in inspect(engine).get_table_names(schema=schema)
    finally:
        if schema:
            command.downgrade(cfg, "base")
        engine.dispose()


def test_device_schema_and_triggers(owner_engine) -> None:
    cfg = make_alembic_config(owner_engine.url.render_as_string(hide_password=False))
    assert ScriptDirectory.from_config(cfg).get_heads() == ["0005_device_sync"]
    schema = "gv" if owner_engine.dialect.name == "postgresql" else None
    inspector = inspect(owner_engine)
    assert set(("device_credentials", "sync_inbox", "sync_conflicts")) <= set(
        inspector.get_table_names(schema=schema)
    )
    foreign_keys = inspector.get_foreign_keys("sync_inbox", schema=schema)
    assert any(
        fk["constrained_columns"] == ["run_id"] and fk["referred_table"] == "analysis_runs"
        for fk in foreign_keys
    )
    users = seed_users(owner_engine)
    device_id = seed_device(owner_engine, users["admin"])
    credential_id = uuid4()
    with owner_engine.begin() as conn:
        conn.execute(
            DeviceCredential.__table__.insert().values(
                id=credential_id,
                device_id=device_id,
                secret_hash="a" * 64,
                created_by_user_id=users["admin"],
                created_at=NOW,
                expires_at=NOW,
                revoked_at=None,
            )
        )
    with pytest.raises(DBAPIError):
        with owner_engine.begin() as conn:
            conn.execute(
                DeviceCredential.__table__.update()
                .where(DeviceCredential.id == credential_id)
                .values(secret_hash="b" * 64)
            )
    with pytest.raises(DBAPIError):
        with owner_engine.begin() as conn:
            conn.execute(
                DeviceCredential.__table__.delete().where(DeviceCredential.id == credential_id)
            )
    with owner_engine.begin() as conn:
        conn.execute(
            DeviceCredential.__table__.update()
            .where(DeviceCredential.id == credential_id)
            .values(revoked_at=NOW)
        )
    with pytest.raises(DBAPIError):
        with owner_engine.begin() as conn:
            conn.execute(
                DeviceCredential.__table__.update()
                .where(DeviceCredential.id == credential_id)
                .values(revoked_at=None)
            )
    with owner_engine.begin() as conn:
        conn.execute(
            Device.__table__.update()
            .where(Device.id == device_id)
            .values(status="retired", retired_at=NOW)
        )
    with pytest.raises(DBAPIError):
        with owner_engine.begin() as conn:
            conn.execute(
                Device.__table__.update().where(Device.id == device_id).values(status="active")
            )
    inbox_id, conflict_id = uuid4(), uuid4()
    with owner_engine.begin() as conn:
        conn.execute(
            SyncInbox.__table__.insert().values(
                id=inbox_id,
                device_id=device_id,
                idempotency_key="one",
                payload_sha256="a" * 64,
                event_type="capture_pair_upload",
                committed_at=NOW,
            )
        )
        conn.execute(
            SyncConflict.__table__.insert().values(
                id=conflict_id,
                device_id=device_id,
                idempotency_key="one",
                expected_payload_sha256="a" * 64,
                received_payload_sha256="b" * 64,
                received_at=NOW,
                resolution="pending",
            )
        )
    with pytest.raises(DBAPIError):
        with owner_engine.begin() as conn:
            conn.execute(
                SyncInbox.__table__.update()
                .where(SyncInbox.id == inbox_id)
                .values(event_type="analysis_run_upload")
            )
    with owner_engine.begin() as conn:
        conn.execute(
            SyncConflict.__table__.update()
            .where(SyncConflict.id == conflict_id)
            .values(resolution="rejected", resolved_by_user_id=users["admin"], resolved_at=NOW)
        )
    with pytest.raises(DBAPIError):
        with owner_engine.begin() as conn:
            conn.execute(
                SyncConflict.__table__.update()
                .where(SyncConflict.id == conflict_id)
                .values(resolution="accepted_as_new_key")
            )


def test_postgres_runtime_device_privileges(owner_engine) -> None:
    if owner_engine.dialect.name != "postgresql":
        return
    with owner_engine.connect() as conn:
        assert conn.execute(
            text("SELECT has_table_privilege('gv_runtime', 'gv.device_credentials', 'SELECT')")
        ).scalar_one()
        assert conn.execute(
            text("SELECT has_column_privilege('gv_runtime', 'gv.devices', 'status', 'UPDATE')")
        ).scalar_one()
        assert not conn.execute(
            text(
                "SELECT has_column_privilege('gv_runtime', 'gv.devices', 'display_name', 'UPDATE')"
            )
        ).scalar_one()
        for table in ("device_credentials", "sync_inbox", "sync_conflicts"):
            assert not conn.execute(
                text(f"SELECT has_table_privilege('gv_runtime', 'gv.{table}', 'DELETE')")
            ).scalar_one()
            assert not conn.execute(
                text(f"SELECT has_table_privilege('gv_runtime', 'gv.{table}', 'TRUNCATE')")
            ).scalar_one()
    users = seed_users(owner_engine)
    device_id, credential_id, inbox_id, conflict_id = (uuid4() for _ in range(4))
    with owner_engine.begin() as conn:
        conn.exec_driver_sql("SET LOCAL ROLE gv_runtime")
        conn.execute(
            Device.__table__.insert().values(
                id=device_id,
                display_name="Runtime device",
                hardware_profile="legacy_rpi_noir",
                hal_mode="legacy_pi",
                status="active",
                registered_by_user_id=users["admin"],
                created_at=NOW,
                last_seen_at=None,
                retired_at=None,
            )
        )
        conn.execute(
            Device.__table__.update().where(Device.id == device_id).values(last_seen_at=NOW)
        )
        conn.execute(
            DeviceCredential.__table__.insert().values(
                id=credential_id,
                device_id=device_id,
                secret_hash="a" * 64,
                created_by_user_id=users["admin"],
                created_at=NOW,
                expires_at=NOW,
                revoked_at=None,
            )
        )
        assert (
            conn.execute(
                text("SELECT count(*) FROM gv.device_credentials WHERE device_id = :id"),
                {"id": device_id},
            ).scalar_one()
            == 1
        )
        conn.execute(
            DeviceCredential.__table__.update()
            .where(DeviceCredential.id == credential_id)
            .values(revoked_at=NOW)
        )
        conn.execute(
            SyncInbox.__table__.insert().values(
                id=inbox_id,
                device_id=device_id,
                idempotency_key="runtime",
                payload_sha256="a" * 64,
                event_type="capture_pair_upload",
                committed_at=NOW,
            )
        )
        conn.execute(
            SyncConflict.__table__.insert().values(
                id=conflict_id,
                device_id=device_id,
                idempotency_key="runtime",
                expected_payload_sha256="a" * 64,
                received_payload_sha256="b" * 64,
                received_at=NOW,
                resolution="pending",
            )
        )
        conn.execute(
            SyncConflict.__table__.update()
            .where(SyncConflict.id == conflict_id)
            .values(resolution="rejected", resolved_by_user_id=users["admin"], resolved_at=NOW)
        )
    with pytest.raises(DBAPIError):
        with owner_engine.begin() as conn:
            conn.exec_driver_sql("SET LOCAL ROLE gv_runtime")
            conn.execute(
                DeviceCredential.__table__.update()
                .where(DeviceCredential.id == credential_id)
                .values(secret_hash="b" * 64)
            )
    with pytest.raises(DBAPIError):
        with owner_engine.begin() as conn:
            conn.exec_driver_sql("SET LOCAL ROLE gv_runtime")
            conn.exec_driver_sql("TRUNCATE gv.sync_inbox")
