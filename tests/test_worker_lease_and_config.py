"""Lease heartbeat during inference, registered NIR for B_nir, and job runtime_config.

All predictors, registries and registration results here are test-only stand-ins; they
exercise backend wiring, not scientific behaviour.
"""

import time
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pytest
from PIL import Image
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.core_adapter import runtime
from app.core_adapter.runtime import (
    InferenceInputError,
    apply_runtime_config,
    compute_config_sha256,
    model_manifest,
)
from app.models.analysis import JobQueue
from app.models.results import AnalysisRun, RunSeal
from app.services.inference_worker import InferenceWorker
from tests.test_inference_worker import FixturePredictor, FixtureRegistry, FixtureStorage, enqueue

pytest_plugins = ("tests.test_job_queue",)


def _test_only_manifest():
    row = SimpleNamespace(
        class_map_json={},
        family="test-only",
        arm_code="A_rgb",
        version_tag="v1",
        sha256="a" * 64,
        secondary_sha256=None,
        input_size=640,
    )
    return model_manifest(row, Path("/nonexistent/test-only.onnx"))


def test_heartbeat_keeps_lease_through_slow_inference(queue_env):
    enqueue(queue_env)
    engine = queue_env[0]
    settings = Settings(lease_ttl_seconds=3, heartbeat_seconds=1)

    class SlowPredictor(FixturePredictor):
        def predict(self, image):
            time.sleep(4.5)  # longer than the 3 s lease: only the heartbeat keeps it
            return super().predict(image)

    worker = InferenceWorker(engine, settings, FixtureStorage(), FixtureRegistry(), SlowPredictor)
    assert worker.run_once()
    with Session(engine) as session:
        job = session.execute(select(JobQueue)).scalar_one()
        assert job.status == "succeeded" and job.lease_generation == 1
        assert session.execute(select(func.count()).select_from(RunSeal)).scalar_one() == 1


def test_lost_lease_during_inference_publishes_nothing(queue_env):
    enqueue(queue_env)
    engine = queue_env[0]
    settings = Settings(lease_ttl_seconds=3, heartbeat_seconds=1)
    worker = InferenceWorker(engine, settings, FixtureStorage(), FixtureRegistry(), None)

    class StolenPredictor(FixturePredictor):
        def predict(self, image):
            with engine.begin() as conn:
                conn.execute(JobQueue.__table__.update().values(worker_lease_id="other-worker"))
            time.sleep(1.5)  # let the heartbeat observe the loss
            # Hand the lease back so the final renew would pass: only the heartbeat's
            # lost flag can stop publication here.
            with engine.begin() as conn:
                conn.execute(
                    JobQueue.__table__.update().values(worker_lease_id=worker.worker_lease_id)
                )
            return super().predict(image)

    worker.predictor_factory = StolenPredictor
    assert not worker.run_once()
    with engine.connect() as conn:
        assert conn.execute(select(func.count()).select_from(AnalysisRun)).scalar_one() == 0


def _infer_context(**changes):
    context = {
        "run_id": "00000000-0000-0000-0000-000000000001",
        "sample_id": "s",
        "session_id": "c",
        "image_pair_id": "p",
        "capture_source": "test-only",
        "inference_location": "host_api",
        "hardware_profile": "test",
        "quantification_paradigm": "paradigm_1_end_to_end",
        "config_sha256": compute_config_sha256({}),
        "precision": "fp32",
        "artifact_identity_sha256": "b" * 64,
        "rgb_sha256": "c" * 64,
        "nir_sha256": "d" * 64,
        "worker_lease_id": "w",
        "lease_generation": 1,
        "attempt": 1,
    }
    context.update(changes)
    return context


def _png(mode, value):
    shape = (8, 8, 3) if mode == "RGB" else (8, 8)
    stream = BytesIO()
    Image.fromarray(np.full(shape, value, dtype=np.uint8), mode).save(stream, format="PNG")
    return stream.getvalue()


@pytest.mark.parametrize("status", ["converged", "failed"])
def test_nir_arm_predicts_on_registered_nir(monkeypatch, status):
    aligned = np.full((8, 8), 7, dtype=np.uint8)
    monkeypatch.setattr(
        runtime,
        "register_nir_to_rgb_ecc",
        lambda _bgr, _nir: SimpleNamespace(
            status=status,
            aligned_nir=aligned,
            valid_overlap_mask=np.ones((8, 8), dtype=np.uint8),
            registration_residual_px=None,
            residual_measurement_source=None,
            ecc_correlation=None,
        ),
    )
    seen = []

    class RecordingPredictor:
        def predict(self, image):
            seen.append(image)
            return []

    manifest = SimpleNamespace(
        model_arm="B_nir",
        model_family="test-only",
        model_version="v1",
        primary_sha256="a" * 64,
        secondary_sha256=None,
        input_size=640,
    )
    rgb, raw_nir = _png("RGB", 0), _png("L", 200)
    if status == "converged":
        runtime.infer(manifest, RecordingPredictor(), rgb, raw_nir, _infer_context())
        assert seen[0].shape == (8, 8, 3) and (seen[0] == 7).all()
    else:
        with pytest.raises(InferenceInputError) as error:
            runtime.infer(manifest, RecordingPredictor(), rgb, raw_nir, _infer_context())
        assert error.value.code == "registration_failed" and not seen


def test_runtime_config_thresholds_reach_predictor_manifest():
    config = {"conf_threshold": 0.4, "nms_iou_threshold": 0.5, "input_size": 640}
    applied = apply_runtime_config(_test_only_manifest(), config, compute_config_sha256(config))
    assert (applied.conf_threshold, applied.nms_iou_threshold) == (0.4, 0.5)
    unchanged = apply_runtime_config(_test_only_manifest(), {}, compute_config_sha256({}))
    assert (unchanged.conf_threshold, unchanged.nms_iou_threshold) == (0.25, 0.45)


@pytest.mark.parametrize(
    ("config", "digest", "code"),
    [
        ({"conf_threshold": 0.4}, "a" * 64, "runtime_config_hash_mismatch"),
        ({"unknown_knob": 1}, None, "runtime_config_unsupported"),
        ({"input_size": 320}, None, "runtime_config_unsupported"),
        ({"conf_threshold": 0.0}, None, "runtime_config_unsupported"),
        ({"nms_iou_threshold": 1.5}, None, "runtime_config_unsupported"),
        ({"conf_threshold": True}, None, "runtime_config_unsupported"),
    ],
)
def test_runtime_config_rejects_unapplied_or_mismatched_values(config, digest, code):
    with pytest.raises(InferenceInputError) as error:
        apply_runtime_config(_test_only_manifest(), config, digest or compute_config_sha256(config))
    assert error.value.code == code


def test_worker_applies_job_runtime_config_and_seals_it(queue_env):
    config = {"conf_threshold": 0.4, "nms_iou_threshold": 0.5}
    enqueue(queue_env, runtime_config=config, config_sha256=compute_config_sha256(config))
    engine = queue_env[0]
    built = []

    class ManifestRegistry(FixtureRegistry):
        def resolve(self, _artifact_id):
            return _test_only_manifest()

    def factory(manifest):
        built.append(manifest)
        return FixturePredictor(manifest)

    worker = InferenceWorker(engine, Settings(), FixtureStorage(), ManifestRegistry(), factory)
    assert worker.run_once()
    assert (built[0].conf_threshold, built[0].nms_iou_threshold) == (0.4, 0.5)
    with engine.connect() as conn:
        assert conn.execute(select(func.count()).select_from(RunSeal)).scalar_one() == 1


def test_worker_rejects_config_hash_mismatch_permanently(queue_env):
    enqueue(queue_env, runtime_config={"conf_threshold": 0.4})
    engine = queue_env[0]
    worker = InferenceWorker(
        engine, Settings(), FixtureStorage(), FixtureRegistry(), FixturePredictor
    )
    assert worker.run_once()
    with Session(engine) as session:
        job = session.execute(select(JobQueue)).scalar_one()
        assert job.status == "failed" and job.last_error == "runtime_config_hash_mismatch"
        assert session.execute(select(func.count()).select_from(AnalysisRun)).scalar_one() == 0
