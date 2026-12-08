"""M3 catalog, reversibility, and SQL protection on both engines."""

from uuid import uuid4

import pytest
from alembic.script import ScriptDirectory
from sqlalchemy import inspect, text
from sqlalchemy.exc import DBAPIError

from alembic import command
from app.db.engine import create_db_engine
from app.models.analysis import CalibrationProfile, ModelArtifact
from tests.capture_support import NOW, seed_asset, seed_users
from tests.conftest import make_alembic_config

TABLES = {"calibration_profiles", "model_artifacts", "job_queue", "job_attempts"}
RESULT_TABLES = {"analysis_runs", "predicted_instances", "kernel_measurements", "run_seals"}


def test_round_trip(db_url):
    cfg = make_alembic_config(db_url)
    assert ScriptDirectory.from_config(cfg).get_heads() == ["0003_analysis"]
    engine = create_db_engine(db_url)
    schema = "gv" if engine.dialect.name == "postgresql" else None
    try:
        command.upgrade(cfg, "head")
        names = set(inspect(engine).get_table_names(schema=schema))
        assert TABLES <= names
        assert not names & RESULT_TABLES
        command.check(cfg)
        command.downgrade(cfg, "0002_capture")
        assert not TABLES & set(inspect(engine).get_table_names(schema=schema))
        command.upgrade(cfg, "head")
        command.check(cfg)
    finally:
        command.downgrade(cfg, "base")
        engine.dispose()


def test_immutable_calibration_and_retire_once(migrated_db_url):
    engine = create_db_engine(migrated_db_url)
    try:
        users = seed_users(engine)
        sha = seed_asset(engine)
        calibration_id, artifact_id = uuid4(), uuid4()
        with engine.begin() as conn:
            conn.execute(
                CalibrationProfile.__table__.insert().values(
                    id=calibration_id,
                    version_tag="v1",
                    image_width_px=1,
                    image_height_px=1,
                    is_valid=True,
                    calibrated_at=NOW,
                    created_at=NOW,
                )
            )
            conn.execute(
                ModelArtifact.__table__.insert().values(
                    id=artifact_id,
                    family="yolo11n-seg",
                    arm_code="A_rgb",
                    version_tag="v1",
                    runtime_format="onnx",
                    precision="fp32",
                    sha256=sha,
                    artifact_manifest_sha256=sha,
                    artifact_identity_sha256="d" * 64,
                    input_channels=3,
                    input_size=640,
                    class_map_json={},
                    registered_by_user_id=users["admin"],
                    created_at=NOW,
                )
            )
        with pytest.raises(DBAPIError), engine.begin() as conn:
            conn.execute(CalibrationProfile.__table__.update().values(is_valid=False))
        with pytest.raises(DBAPIError), engine.begin() as conn:
            conn.execute(CalibrationProfile.__table__.delete())
        with engine.begin() as conn:
            conn.execute(ModelArtifact.__table__.update().values(retired_at=NOW))
        with pytest.raises(DBAPIError), engine.begin() as conn:
            conn.execute(ModelArtifact.__table__.update().values(version_tag="v2"))
        with pytest.raises(DBAPIError), engine.begin() as conn:
            conn.execute(ModelArtifact.__table__.update().values(retired_at=NOW))
        with pytest.raises(DBAPIError), engine.begin() as conn:
            conn.execute(ModelArtifact.__table__.delete())
        if engine.dialect.name == "postgresql":
            for name in TABLES:
                with pytest.raises(DBAPIError), engine.begin() as conn:
                    conn.execute(text(f"TRUNCATE gv.{name}"))
            with engine.connect() as conn:
                assert not conn.execute(
                    text("SELECT has_table_privilege('gv_runtime', 'gv.job_queue', 'DELETE')")
                ).scalar_one()
    finally:
        engine.dispose()
