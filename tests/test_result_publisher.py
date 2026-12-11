"""Transactional publication and fencing on SQLite and local PostgreSQL."""

import json
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy import event, func, select, text
from sqlalchemy.exc import DBAPIError

from app.core_adapter.grainvision_results import validate_mask
from app.db.engine import create_db_engine
from app.models.results import AnalysisRun, KernelMeasurement, PredictedInstance, RunSeal
from app.services.result_publisher import (
    MaskTooLarge,
    PublishPayload,
    ResultPublishError,
    build_publish,
)
from tests.test_job_queue import enqueue

pytest_plugins = ("tests.test_job_queue",)

_GOLDEN = Path(__file__).resolve().parents[1] / "fixtures/wg3/kernel-v1-golden-provisional.json"
_TABLES = (AnalysisRun, PredictedInstance, KernelMeasurement, RunSeal)


def _payload(claimed, env):
    record = json.loads(_GOLDEN.read_text())["record"]
    record["run_id"] = str(claimed.run_id)
    record["kernel_id"] = f"{claimed.run_id}:k1"
    record["image_pair_id"] = str(env[3])
    record["model_artifact_sha256"] = "a" * 64
    record["runtime_config"]["config_sha256"] = "a" * 64
    record["quantification_paradigm"] = "paradigm_1_end_to_end"
    return PublishPayload(claimed.run_id, {"fixture": "provisional"}, [record])


def _counts(engine, run_id):
    with engine.connect() as conn:
        return tuple(
            conn.execute(
                select(func.count())
                .select_from(table)
                .where((table.id if table is AnalysisRun else table.run_id) == run_id)
            ).scalar_one()
            for table in _TABLES
        )


def test_expired_then_reclaimed_publish_once(queue_env):
    enqueue(queue_env)
    engine, service = queue_env[:2]
    old = service.claim_next("old", ttl_ms=0)
    assert old is not None
    assert not service.renew(old)
    assert not service.complete(old, build_publish(_payload(old, queue_env)))
    assert _counts(engine, old.run_id) == (0, 0, 0, 0)
    assert service.sweep_expired() == 1
    from app.models.analysis import JobQueue

    with engine.begin() as conn:
        conn.execute(JobQueue.__table__.update().values(next_attempt_at_ms=0))
    new = service.claim_next("new")
    assert new is not None and new.lease_generation == 2 and new.run_id == old.run_id
    assert service.complete(new, build_publish(_payload(new, queue_env)))
    assert not service.complete(old, build_publish(_payload(old, queue_env)))
    assert _counts(engine, old.run_id) == (1, 0, 1, 1)


def test_partial_failure_rolls_back_all_result_rows(queue_env):
    enqueue(queue_env)
    engine, service = queue_env[:2]
    claimed = service.claim_next("worker")
    assert claimed is not None
    publish = build_publish(_payload(claimed, queue_env))

    def fail_after_publish(session):
        publish(session)
        raise RuntimeError("injected after seal")

    with pytest.raises(RuntimeError, match="injected"):
        service.complete(claimed, fail_after_publish)
    assert _counts(engine, claimed.run_id) == (0, 0, 0, 0)
    assert service.complete(claimed, publish)
    assert _counts(engine, claimed.run_id) == (1, 0, 1, 1)


def test_oversized_mask_rejects_without_truncation(queue_env):
    enqueue(queue_env)
    engine, service = queue_env[:2]
    claimed = service.claim_next("worker")
    payload = _payload(claimed, queue_env)
    oversized = {"size": [1, 1], "counts": "A" * 65536}
    payload = replace(
        payload,
        predicted_instances=(
            {"class_code": "grain", "mask_rle": oversized, "bbox_xyxy_px": [0, 0, 1, 1]},
        ),
    )
    with pytest.raises(MaskTooLarge, match="mask_too_large"):
        service.complete(claimed, build_publish(payload))
    assert _counts(engine, claimed.run_id) == (0, 0, 0, 0)


def test_malformed_second_record_rolls_back(queue_env):
    enqueue(queue_env)
    engine, service = queue_env[:2]
    claimed = service.claim_next("worker")
    payload = _payload(claimed, queue_env)
    malformed = {**payload.kernels[0], "kernel_id": "broken", "kernel_index": 2, "grain_pixels": -1}
    with pytest.raises(ResultPublishError, match="invalid core kernel record"):
        service.complete(
            claimed, build_publish(replace(payload, kernels=(*payload.kernels, malformed)))
        )
    assert _counts(engine, claimed.run_id) == (0, 0, 0, 0)


def test_sealed_results_reject_late_children_and_mutation(queue_env):
    enqueue(queue_env)
    engine, service = queue_env[:2]
    claimed = service.claim_next("worker")
    assert claimed is not None
    payload = _payload(claimed, queue_env)
    mask = payload.kernels[0]["grain_mask_rle"]
    payload = replace(
        payload,
        predicted_instances=(
            {"class_code": "grain", "mask_rle": mask, "bbox_xyxy_px": [0, 0, 1, 1]},
        ),
    )
    assert service.complete(claimed, build_publish(payload))
    assert _counts(engine, claimed.run_id) == (1, 1, 1, 1)
    with engine.connect() as conn:
        stored = conn.execute(
            select(PredictedInstance.mask_rle_json, PredictedInstance.mask_sha256).where(
                PredictedInstance.run_id == claimed.run_id
            )
        ).one()
    assert stored.mask_sha256 == validate_mask(stored.mask_rle_json)[0]

    for model, changes in (
        (PredictedInstance, {"id": uuid4(), "instance_index": 2}),
        (KernelMeasurement, {"id": uuid4(), "kernel_index": 2, "kernel_id": "late"}),
    ):
        table = model.__table__
        with engine.connect() as conn:
            original = dict(
                conn.execute(select(table).where(table.c.run_id == claimed.run_id)).mappings().one()
            )
        with pytest.raises(DBAPIError, match="run is sealed"), engine.begin() as conn:
            conn.execute(table.insert().values(**{**original, **changes}))

    for model, key in (
        (AnalysisRun, "id"),
        (PredictedInstance, "run_id"),
        (KernelMeasurement, "run_id"),
        (RunSeal, "run_id"),
    ):
        table = model.__table__
        predicate = table.c[key] == claimed.run_id
        with pytest.raises(DBAPIError), engine.begin() as conn:
            conn.execute(table.update().where(predicate).values(**{key: claimed.run_id}))
        with pytest.raises(DBAPIError), engine.begin() as conn:
            conn.execute(table.delete().where(predicate))
    assert _counts(engine, claimed.run_id) == (1, 1, 1, 1)


def test_postgres_result_truncate_and_runtime_grants(queue_env):
    engine = queue_env[0]
    if engine.dialect.name != "postgresql":
        pytest.skip("PostgreSQL privileges and TRUNCATE only")
    tables = ("analysis_runs", "predicted_instances", "kernel_measurements", "run_seals")
    for table in tables:
        with pytest.raises(DBAPIError), engine.begin() as conn:
            conn.exec_driver_sql(f"TRUNCATE gv.{table}")
        with engine.connect() as conn:
            for privilege in ("UPDATE", "DELETE", "TRUNCATE"):
                assert not conn.execute(
                    text("SELECT has_table_privilege('gv_runtime', :table, :privilege)"),
                    {"table": f"gv.{table}", "privilege": privilege},
                ).scalar_one()

    runtime = create_db_engine(engine.url.render_as_string(hide_password=False))

    @event.listens_for(runtime, "connect")
    def _set_runtime_role(dbapi_connection, _record):
        cursor = dbapi_connection.cursor()
        cursor.execute("SET ROLE gv_runtime")
        cursor.close()
        dbapi_connection.commit()

    try:
        for table in tables:
            for statement in (
                f"UPDATE gv.{table} SET run_id = run_id"
                if table != "analysis_runs"
                else "UPDATE gv.analysis_runs SET id = id",
                f"DELETE FROM gv.{table}",
                f"TRUNCATE gv.{table}",
            ):
                with pytest.raises(DBAPIError, match="permission denied"), runtime.begin() as conn:
                    conn.exec_driver_sql(statement)
    finally:
        runtime.dispose()
