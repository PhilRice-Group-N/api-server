"""Database enforcement for M2 capture rows on SQLite and PostgreSQL."""

from __future__ import annotations

from datetime import timedelta
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, select, text
from sqlalchemy.exc import DBAPIError, StatementError

from app.db.capture import CaptureUnitOfWorkFactory
from app.db.engine import create_db_engine
from app.domain.capture_contract import AssetRecord, UniquenessConflict
from app.models.capture import Asset, CaptureSession, Cultivar, Device, ImagePair, Sample
from tests.capture_support import (
    HASH_A,
    HASH_B,
    HASH_C,
    NOW,
    seed_asset,
    seed_cultivar,
    seed_device,
    seed_pair,
    seed_sample,
    seed_session,
    seed_users,
)

pytest_plugins = ("tests.capture_support",)


@pytest.fixture
def rows(owner_engine: Engine) -> dict[str, object]:
    users = seed_users(owner_engine)
    cultivar = seed_cultivar(owner_engine)
    other_cultivar = seed_cultivar(owner_engine, nsic_code="NSIC Rc 160")
    device = seed_device(owner_engine, users["admin"])
    other_device = seed_device(owner_engine, users["admin"])
    sample = seed_sample(owner_engine, users["admin"], cultivar_id=cultivar)
    session = seed_session(owner_engine, sample, user_id=users["admin"], device_id=device)
    for digest in (HASH_A, HASH_B, HASH_C):
        seed_asset(owner_engine, digest)
    pair = seed_pair(owner_engine, session, user_id=users["admin"])
    return {
        "users": users,
        "cultivar": cultivar,
        "other_cultivar": other_cultivar,
        "device": device,
        "other_device": other_device,
        "sample": sample,
        "session": session,
        "pair": pair,
    }


def _values(table, engine: Engine, key: str, identifier: UUID | str) -> dict[str, object]:
    with engine.connect() as conn:
        row = conn.execute(select(table).where(table.c[key] == identifier)).mappings().one()
    return dict(row)


def _reject_insert(engine: Engine, table, values: dict[str, object], constraint: str) -> None:
    with pytest.raises(DBAPIError, match=constraint), engine.begin() as conn:
        conn.execute(table.insert(), values)


def test_all_named_checks_reject_invalid_values(
    owner_engine: Engine, rows: dict[str, object]
) -> None:
    users = rows["users"]
    device_values = _values(Device.__table__, owner_engine, "id", rows["device"])
    for field, bad, check in (
        ("hal_mode", "unknown", "ck_devices_hal_mode"),
        ("status", "unknown", "ck_devices_status"),
    ):
        _reject_insert(
            owner_engine, Device.__table__, {**device_values, "id": uuid4(), field: bad}, check
        )

    sample_values = _values(Sample.__table__, owner_engine, "id", rows["sample"])
    _reject_insert(
        owner_engine,
        Sample.__table__,
        {
            **sample_values,
            "id": uuid4(),
            "sample_code": "INVALID-PILOT",
            "cultivar_id": None,
            "is_pilot": False,
        },
        "ck_samples_pilot_cultivar",
    )

    asset_values = _values(Asset.__table__, owner_engine, "sha256", HASH_A)
    for digest in ("A" * 64, "a" * 63, "g" * 64):
        _reject_insert(
            owner_engine, Asset.__table__, {**asset_values, "sha256": digest}, "ck_assets_sha256"
        )
    for field, bad, check in (
        ("byte_size", 0, "ck_assets_byte_size"),
        ("width_px", 0, "ck_assets_width_px"),
        ("height_px", -1, "ck_assets_height_px"),
        ("storage_backend", "unknown", "ck_assets_storage_backend"),
    ):
        _reject_insert(
            owner_engine, Asset.__table__, {**asset_values, "sha256": "d" * 64, field: bad}, check
        )

    session_values = _values(CaptureSession.__table__, owner_engine, "id", rows["session"])
    _reject_insert(
        owner_engine,
        CaptureSession.__table__,
        {
            **session_values,
            "id": uuid4(),
            "capture_source": "unknown",
        },
        "ck_capture_sessions_capture_source",
    )
    pair_values = _values(ImagePair.__table__, owner_engine, "id", rows["pair"])
    pair_values.update(id=uuid4(), frame_index=1)
    for field, bad, check in (
        ("frame_index", -1, "ck_image_pairs_frame_index"),
        ("rgb_sha256", "A" * 64, "ck_image_pairs_rgb_sha256"),
        ("nir_sha256", "a" * 63, "ck_image_pairs_nir_sha256"),
        ("source_manifest_sha256", "g" * 64, "ck_image_pairs_source_manifest_sha256"),
        ("nir_sha256", HASH_A, "ck_image_pairs_distinct_nir"),
        ("pairing_method", "unknown", "ck_image_pairs_pairing_method"),
        ("qc_status", "unknown", "ck_image_pairs_qc_status"),
        ("ingested_via", "unknown", "ck_image_pairs_ingested_via"),
        ("ingested_via", "edge_sync", "ck_image_pairs_ingest_attribution"),
    ):
        values = {**pair_values, field: bad}
        if field == "ingested_via" and bad == "unknown":
            values["ingested_by_user_id"] = None
        _reject_insert(owner_engine, ImagePair.__table__, values, check)
    assert users["admin"] is not None


@pytest.mark.parametrize(
    ("user", "creator", "device", "source", "check"),
    [
        ("staff", None, None, "dataset_replay", None),
        ("staff", None, None, "legacy_rpi_noir", "ck_capture_sessions_device_required"),
        (None, "same", None, "dataset_replay", "ck_capture_sessions_device_creator"),
        (None, "same", "other", "dataset_replay", "ck_capture_sessions_device_creator"),
        (None, "same", "same", "dataset_replay", None),
        ("staff", "same", "same", "dataset_replay", "ck_capture_sessions_one_creator"),
        (None, None, "same", "dataset_replay", "ck_capture_sessions_one_creator"),
    ],
)
def test_gv_b01_creator_matrix(
    owner_engine: Engine,
    rows: dict[str, object],
    user: str | None,
    creator: str | None,
    device: str | None,
    source: str,
    check: str | None,
) -> None:
    values = _values(CaptureSession.__table__, owner_engine, "id", rows["session"])
    values.update(
        id=uuid4(),
        created_by_user_id=rows["users"]["admin"] if user else None,
        created_by_device_id=rows["device"] if creator else None,
        device_id=rows["device"] if device == "same" else rows["other_device"] if device else None,
        capture_source=source,
    )
    if check is None:
        with owner_engine.begin() as conn:
            conn.execute(CaptureSession.__table__.insert(), values)
    else:
        _reject_insert(owner_engine, CaptureSession.__table__, values, check)


def test_foreign_keys_reject_unknown_parents(owner_engine: Engine, rows: dict[str, object]) -> None:
    unknown = uuid4()
    sample = _values(Sample.__table__, owner_engine, "id", rows["sample"])
    for field in ("cultivar_id", "created_by_user_id"):
        with pytest.raises(DBAPIError), owner_engine.begin() as conn:
            conn.execute(
                Sample.__table__.insert(),
                {
                    **sample,
                    "id": uuid4(),
                    "sample_code": f"FK-{uuid4()}",
                    field: unknown,
                },
            )
    session = _values(CaptureSession.__table__, owner_engine, "id", rows["session"])
    for field in (
        "sample_id",
        "device_id",
        "operator_user_id",
        "created_by_user_id",
        "created_by_device_id",
    ):
        values = {**session, "id": uuid4(), field: unknown}
        if field == "created_by_device_id":
            values["created_by_user_id"] = None
            values["device_id"] = unknown
        with pytest.raises(DBAPIError), owner_engine.begin() as conn:
            conn.execute(CaptureSession.__table__.insert(), values)
    pair = _values(ImagePair.__table__, owner_engine, "id", rows["pair"])
    for field, bad in (
        ("session_id", unknown),
        ("rgb_sha256", "d" * 64),
        ("nir_sha256", "d" * 64),
        ("source_manifest_sha256", "d" * 64),
        ("ingested_by_user_id", unknown),
    ):
        with pytest.raises(DBAPIError), owner_engine.begin() as conn:
            conn.execute(
                ImagePair.__table__.insert(), {**pair, "id": uuid4(), "frame_index": 1, field: bad}
            )
    with pytest.raises(DBAPIError), owner_engine.begin() as conn:
        conn.execute(Cultivar.__table__.delete().where(Cultivar.id == rows["cultivar"]))


def test_immutable_columns_and_allowed_transitions(
    owner_engine: Engine, rows: dict[str, object]
) -> None:
    immutable = {
        Device: ("id", "registered_by_user_id", "created_at"),
        Sample: ("id", "sample_code", "is_pilot", "created_by_user_id", "created_at"),
        Asset: (
            "sha256",
            "first_registered_role",
            "media_type",
            "byte_size",
            "width_px",
            "height_px",
            "storage_backend",
            "created_at",
        ),
        CaptureSession: (
            "id",
            "sample_id",
            "device_id",
            "capture_source",
            "operator_user_id",
            "created_by_user_id",
            "created_by_device_id",
            "started_at",
            "notes",
            "created_at",
        ),
        ImagePair: tuple(column.name for column in ImagePair.__table__.columns),
    }
    identifiers = {
        Device: rows["device"],
        Sample: rows["sample"],
        Asset: HASH_A,
        CaptureSession: rows["session"],
        ImagePair: rows["pair"],
    }
    for model, fields in immutable.items():
        table = model.__table__
        key = "sha256" if model is Asset else "id"
        values = _values(table, owner_engine, key, identifiers[model])
        for field in fields:
            original = values[field]
            changed = (
                uuid4()
                if isinstance(original, UUID) or field.endswith("_id")
                else NOW + timedelta(days=1)
                if hasattr(original, "utcoffset")
                else NOW
                if field.endswith("_at")
                else {}
                if field.endswith("_json")
                else False
                if original is True
                else True
                if original is False
                else "changed"
                if isinstance(original, str)
                else 2
                if isinstance(original, int)
                else "changed"
            )
            # The trigger message proves the trigger, not an FK or CHECK, refused it.
            with (
                pytest.raises(DBAPIError, match="immutable|not permitted"),
                owner_engine.begin() as conn,
            ):
                conn.execute(
                    table.update()
                    .where(table.c[key] == identifiers[model])
                    .values({field: changed})
                )

    with owner_engine.begin() as conn:
        conn.execute(
            Device.__table__.update()
            .where(Device.id == rows["device"])
            .values(
                display_name="Updated device",
                status="retired",
                last_seen_at=NOW,
                retired_at=NOW,
            )
        )
        conn.execute(Asset.__table__.update().where(Asset.sha256 == HASH_A).values(purged_at=NOW))
        conn.execute(
            Sample.__table__.update()
            .where(Sample.id == rows["sample"])
            .values(
                archived_at=NOW,
                provenance_note="Updated provenance",
            )
        )
    with pytest.raises(DBAPIError), owner_engine.begin() as conn:
        conn.execute(
            Asset.__table__.update()
            .where(Asset.sha256 == HASH_A)
            .values(purged_at=NOW + timedelta(days=1))
        )
    with pytest.raises(DBAPIError), owner_engine.begin() as conn:
        conn.execute(
            Sample.__table__.update()
            .where(Sample.id == rows["sample"])
            .values(archived_at=NOW + timedelta(days=1))
        )
    with pytest.raises(DBAPIError), owner_engine.begin() as conn:
        conn.execute(
            Sample.__table__.update()
            .where(Sample.id == rows["sample"])
            .values(cultivar_id=rows["other_cultivar"])
        )
    uncaptured = seed_sample(owner_engine, rows["users"]["admin"], cultivar_id=rows["cultivar"])
    with owner_engine.begin() as conn:
        conn.execute(
            Sample.__table__.update()
            .where(Sample.id == uncaptured)
            .values(cultivar_id=rows["other_cultivar"])
        )
    assert (
        _values(Sample.__table__, owner_engine, "id", uncaptured)["cultivar_id"]
        == rows["other_cultivar"]
    )


def test_delete_truncate_replace_and_naive_time(
    owner_engine: Engine, rows: dict[str, object]
) -> None:
    postgres = owner_engine.dialect.name == "postgresql"
    prefix = "gv." if postgres else ""
    for table in ("devices", "samples", "assets", "capture_sessions", "image_pairs"):
        with pytest.raises(DBAPIError), owner_engine.begin() as conn:
            conn.exec_driver_sql(f"DELETE FROM {prefix}{table}")
        if postgres:
            with pytest.raises(DBAPIError), owner_engine.begin() as conn:
                conn.exec_driver_sql(f"TRUNCATE {prefix}{table}")
        else:
            for operation in ("INSERT OR REPLACE", "REPLACE"):
                with pytest.raises(DBAPIError), owner_engine.begin() as conn:
                    conn.exec_driver_sql(f"{operation} INTO {table} SELECT * FROM {table} LIMIT 1")
    if not postgres:
        for operation in ("INSERT OR REPLACE", "REPLACE"):
            with pytest.raises(DBAPIError), owner_engine.begin() as conn:
                conn.exec_driver_sql(f"{operation} INTO cultivars SELECT * FROM cultivars LIMIT 1")
    with pytest.raises(StatementError), owner_engine.begin() as conn:
        conn.execute(
            Cultivar.__table__.insert().values(
                id=uuid4(),
                nsic_code="NAIVE",
                common_name=None,
                grain_type=None,
                created_at=NOW.replace(tzinfo=None),
            )
        )


def test_asset_repository_is_insert_only_and_returns_detached_record(owner_engine: Engine) -> None:
    record = AssetRecord(
        sha256=HASH_A,
        first_registered_role="original_rgb",
        media_type="image/png",
        byte_size=10,
        width_px=1,
        height_px=1,
        storage_backend="local_fs",
        created_at=NOW,
        purged_at=None,
    )
    factory = CaptureUnitOfWorkFactory(owner_engine)
    with factory.write() as scope:
        scope.assets.add(record)
        scope.commit()
    with factory.read() as scope:
        detached = scope.assets.get(HASH_A)
        assert scope.assets.get(HASH_B) is None
    assert detached == record
    with pytest.raises(UniquenessConflict) as caught, factory.write() as scope:
        scope.assets.add(record)
        scope.commit()
    assert caught.value.field == "sha256"
    assert not hasattr(scope.assets, "update")


def test_postgres_runtime_grants_and_platform_revokes(
    owner_engine: Engine, rows: dict[str, object]
) -> None:
    if owner_engine.dialect.name != "postgresql":
        with owner_engine.connect() as conn:
            assert conn.exec_driver_sql("PRAGMA recursive_triggers").scalar_one() == 1
        return
    url = owner_engine.url.set(username="gv_api", password="gv_api_local_only_not_for_prod")
    runtime = create_db_engine(url.render_as_string(hide_password=False))
    try:
        with runtime.begin() as conn:
            assert conn.exec_driver_sql("SELECT current_user").scalar_one() == "gv_api"
            for table in (
                "devices",
                "cultivars",
                "samples",
                "assets",
                "capture_sessions",
                "image_pairs",
            ):
                conn.exec_driver_sql(f"SELECT count(*) FROM gv.{table}").scalar_one()
            conn.execute(
                Cultivar.__table__.insert().values(
                    id=uuid4(),
                    nsic_code="RUNTIME",
                    common_name=None,
                    grain_type=None,
                    created_at=NOW,
                )
            )
            conn.execute(
                Sample.__table__.insert().values(
                    id=uuid4(),
                    sample_code="RUNTIME-BAG",
                    cultivar_id=rows["cultivar"],
                    is_pilot=False,
                    provenance_note=None,
                    created_by_user_id=rows["users"]["admin"],
                    created_at=NOW,
                    archived_at=None,
                )
            )
            conn.execute(
                Asset.__table__.insert().values(
                    sha256="d" * 64,
                    first_registered_role="rgb",
                    media_type="image/png",
                    byte_size=1,
                    width_px=1,
                    height_px=1,
                    storage_backend="local_fs",
                    created_at=NOW,
                    purged_at=None,
                )
            )
            session_id = uuid4()
            conn.execute(
                CaptureSession.__table__.insert().values(
                    id=session_id,
                    sample_id=rows["sample"],
                    device_id=None,
                    capture_source="dataset_replay",
                    operator_user_id=None,
                    created_by_user_id=rows["users"]["admin"],
                    created_by_device_id=None,
                    started_at=NOW,
                    notes=None,
                    created_at=NOW,
                )
            )
            conn.execute(
                ImagePair.__table__.insert().values(
                    id=uuid4(),
                    session_id=session_id,
                    frame_index=0,
                    rgb_sha256="d" * 64,
                    nir_sha256=None,
                    width_px=1,
                    height_px=1,
                    captured_at=None,
                    pairing_method="manual_pairing",
                    camera_telemetry_json=None,
                    qc_status="passed",
                    qc_report_json=None,
                    source_manifest_sha256=None,
                    ingested_via="api_upload",
                    ingested_by_user_id=rows["users"]["admin"],
                    ingested_by_device_id=None,
                    created_at=NOW,
                )
            )
        for table in (
            "devices",
            "cultivars",
            "samples",
            "assets",
            "capture_sessions",
            "image_pairs",
        ):
            operations = ["UPDATE", "DELETE", "TRUNCATE"] + (
                ["INSERT"] if table == "devices" else []
            )
            for operation in operations:
                statement = (
                    f"UPDATE gv.{table} SET created_at = created_at"
                    if operation == "UPDATE"
                    else f"DELETE FROM gv.{table}"
                    if operation == "DELETE"
                    else f"TRUNCATE gv.{table}"
                    if operation == "TRUNCATE"
                    else "INSERT INTO gv.devices (id) "
                    "VALUES ('00000000-0000-0000-0000-000000000000')"
                )
                with (
                    pytest.raises(DBAPIError, match="permission denied"),
                    runtime.begin() as conn,
                ):
                    conn.exec_driver_sql(statement)
    finally:
        runtime.dispose()
    created_roles = []
    with owner_engine.begin() as conn:
        for role in ("anon", "authenticated", "service_role"):
            if conn.execute(text("SELECT to_regrole(:role)"), {"role": role}).scalar_one() is None:
                conn.exec_driver_sql(f"CREATE ROLE {role} NOLOGIN")
                created_roles.append(role)
    try:
        with owner_engine.connect() as conn:
            for role in ("anon", "authenticated", "service_role"):
                for table in (
                    "devices",
                    "cultivars",
                    "samples",
                    "assets",
                    "capture_sessions",
                    "image_pairs",
                ):
                    assert not conn.execute(
                        text("SELECT has_table_privilege(:role, :table, 'SELECT')"),
                        {"role": role, "table": f"gv.{table}"},
                    ).scalar_one()
                for table in ("devices", "samples", "assets"):
                    assert not conn.execute(
                        text("SELECT has_function_privilege(:role, :fn, 'EXECUTE')"),
                        {"role": role, "fn": f"gv.protect_{table}_update()"},
                    ).scalar_one()
            for table in ("devices", "samples", "assets"):
                assert not conn.execute(
                    text(
                        "SELECT EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n "
                        "ON n.oid=p.pronamespace, LATERAL aclexplode(p.proacl) a "
                        "WHERE n.nspname='gv' AND p.proname=:name "
                        "AND a.grantee=0 AND a.privilege_type='EXECUTE')"
                    ),
                    {"name": f"protect_{table}_update"},
                ).scalar_one()
    finally:
        with owner_engine.begin() as conn:
            for role in created_roles:
                conn.exec_driver_sql(f"DROP ROLE {role}")
