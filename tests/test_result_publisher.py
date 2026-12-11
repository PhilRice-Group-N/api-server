"""Transactional publication and fencing on SQLite and local PostgreSQL."""

import json
from pathlib import Path

import pytest
from sqlalchemy import func, select

from app.models.results import AnalysisRun, KernelMeasurement, PredictedInstance, RunSeal
from app.services.result_publisher import PublishPayload, build_publish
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
