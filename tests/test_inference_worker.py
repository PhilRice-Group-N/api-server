"""Worker publication and permanent artifact failure on both engines."""

from io import BytesIO
from types import SimpleNamespace

import numpy as np
import pytest
from PIL import Image
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.config import Settings
from app.core_adapter.runtime import compute_config_sha256
from app.models.analysis import JobQueue
from app.models.results import AnalysisRun, RunSeal
from app.services.artifact_registry import ArtifactMissing
from app.services.inference_worker import InferenceWorker
from tests.test_job_queue import enqueue as _enqueue

EMPTY_CONFIG_SHA256 = compute_config_sha256({})


def enqueue(env, key="one", **changes):
    changes.setdefault("config_sha256", EMPTY_CONFIG_SHA256)
    return _enqueue(env, key, **changes)


pytest_plugins = ("tests.test_job_queue",)


class FixtureStorage:
    def __init__(self):
        image = Image.fromarray(np.zeros((16, 16, 3), dtype=np.uint8), "RGB")
        stream = BytesIO()
        image.save(stream, format="PNG")
        self.content = stream.getvalue()

    def open_verified(self, _digest):
        return BytesIO(self.content)


class FixtureRegistry:
    def __init__(self, missing=False):
        self.missing = missing

    def resolve(self, _artifact_id):
        if self.missing:
            raise ArtifactMissing("missing")
        return SimpleNamespace(
            model_arm="A_rgb",
            model_family="test-only",
            model_version="v1",
            primary_sha256="a" * 64,
            secondary_sha256=None,
            input_size=640,
        )


class FixturePredictor:
    def __init__(self, _manifest):
        pass

    def predict(self, _image):
        return []


def test_worker_seals_once(queue_env):
    enqueue(queue_env)
    engine = queue_env[0]
    worker = InferenceWorker(
        engine, Settings(), FixtureStorage(), FixtureRegistry(), FixturePredictor
    )
    assert worker.run_once()
    assert not worker.run_once()
    with engine.connect() as conn:
        assert conn.execute(select(func.count()).select_from(AnalysisRun)).scalar_one() == 1
        assert conn.execute(select(func.count()).select_from(RunSeal)).scalar_one() == 1


def test_missing_artifact_fails_permanently_without_result(queue_env):
    enqueue(queue_env)
    engine = queue_env[0]
    worker = InferenceWorker(
        engine, Settings(), FixtureStorage(), FixtureRegistry(True), FixturePredictor
    )
    assert worker.run_once()
    with Session(engine) as session:
        job = session.execute(select(JobQueue)).scalar_one()
        assert job.status == "failed" and job.last_error == "artifact_missing"
        assert session.execute(select(func.count()).select_from(AnalysisRun)).scalar_one() == 0


def test_expired_during_inference_reclaims_same_run(queue_env):
    requested = enqueue(queue_env)
    engine = queue_env[0]
    first = InferenceWorker(
        engine, Settings(), FixtureStorage(), FixtureRegistry(), FixturePredictor
    )

    class ExpiringPredictor(FixturePredictor):
        def predict(self, image):
            with engine.begin() as conn:
                conn.execute(update(JobQueue).values(lease_expires_at_ms=0))
            assert first.queue.sweep_expired() == 1
            with engine.begin() as conn:
                conn.execute(update(JobQueue).values(next_attempt_at_ms=0))
            return super().predict(image)

    first.predictor_factory = ExpiringPredictor
    assert not first.run_once()
    with engine.connect() as conn:
        assert conn.execute(select(func.count()).select_from(AnalysisRun)).scalar_one() == 0
    second = InferenceWorker(
        engine, Settings(), FixtureStorage(), FixtureRegistry(), FixturePredictor
    )
    assert second.run_once()
    with Session(engine) as session:
        job = session.execute(select(JobQueue)).scalar_one()
        assert job.run_id == requested.run_id and job.lease_generation == 2
        assert session.execute(select(func.count()).select_from(RunSeal)).scalar_one() == 1


def test_publisher_rejects_invalid_core_record_permanently(queue_env, monkeypatch):
    enqueue(queue_env)
    engine = queue_env[0]
    worker = InferenceWorker(
        engine, Settings(), FixtureStorage(), FixtureRegistry(), FixturePredictor
    )

    def invalid_core_output(_manifest, _predictor, _rgb, _nir, _context):
        return {}, [{"invalid": "kernel"}], []

    monkeypatch.setattr("app.services.inference_worker.infer", invalid_core_output)
    assert worker.run_once()
    with Session(engine) as session:
        job = session.execute(select(JobQueue)).scalar_one()
        assert job.status == "failed" and job.last_error == "invalid_result"
        assert session.execute(select(func.count()).select_from(AnalysisRun)).scalar_one() == 0
        assert session.execute(select(func.count()).select_from(RunSeal)).scalar_one() == 0


def test_same_provenance_seals_identically_in_fresh_databases(migrated_db_url, tmp_path):
    """Software repeatability with fixed job/run provenance on both engines."""
    from contextlib import nullcontext
    from uuid import UUID

    from alembic import command
    from app.db.engine import create_db_engine
    from app.models.analysis import ModelArtifact
    from tests.capture_support import (
        NOW,
        seed_asset,
        seed_cultivar,
        seed_pair,
        seed_sample,
        seed_session,
        seed_users,
    )
    from tests.conftest import make_alembic_config
    from tests.pg_isolation import disposable_postgres_database

    fixed_job = UUID("11111111-1111-4111-8111-111111111111")
    fixed_run = UUID("22222222-2222-4222-8222-222222222222")
    fixed_pair = UUID("33333333-3333-4333-8333-333333333333")
    fixed_artifact = UUID("44444444-4444-4444-8444-444444444444")

    def publish_in(url):
        engine = create_db_engine(url)
        try:
            users = seed_users(engine)
            cultivar = seed_cultivar(engine)
            sample = seed_sample(engine, users["admin"], cultivar_id=cultivar)
            capture = seed_session(engine, sample, user_id=users["admin"])
            seed_asset(engine)
            seed_pair(engine, capture, user_id=users["admin"], id=fixed_pair)
            with engine.begin() as conn:
                conn.execute(
                    ModelArtifact.__table__.insert().values(
                        id=fixed_artifact,
                        family="yolo11n-seg",
                        arm_code="A_rgb",
                        version_tag="fixed",
                        runtime_format="onnx",
                        precision="fp32",
                        sha256="a" * 64,
                        artifact_manifest_sha256="a" * 64,
                        artifact_identity_sha256="d" * 64,
                        input_channels=3,
                        input_size=640,
                        class_map_json={},
                        registered_by_user_id=users["admin"],
                        created_at=NOW,
                    )
                )
                conn.execute(
                    JobQueue.__table__.insert().values(
                        id=fixed_job,
                        run_id=fixed_run,
                        idempotency_key="fixed-test-key",
                        request_sha256="e" * 64,
                        image_pair_id=fixed_pair,
                        model_artifact_id=fixed_artifact,
                        quantification_paradigm="paradigm_1_end_to_end",
                        runtime_config_json={},
                        config_sha256=EMPTY_CONFIG_SHA256,
                        inference_location="host_api",
                        requested_by_user_id=users["admin"],
                        status="queued",
                        attempt_count=0,
                        max_attempts=3,
                        worker_lease_id=None,
                        lease_generation=0,
                        lease_expires_at_ms=None,
                        next_attempt_at_ms=0,
                        created_at=NOW,
                        updated_at=NOW,
                    )
                )
            worker = InferenceWorker(
                engine,
                Settings(),
                FixtureStorage(),
                FixtureRegistry(),
                FixturePredictor,
                worker_lease_id="fixed-test-worker",
                hardware_profile="fixed-test-host",
            )
            assert worker.run_once()
            with Session(engine) as session:
                seal = session.get(RunSeal, fixed_run)
                return seal.json_bytes, seal.csv_bytes, seal.json_sha256, seal.csv_sha256
        finally:
            engine.dispose()

    first = publish_in(migrated_db_url)
    if migrated_db_url.startswith("sqlite"):
        second_url_context = nullcontext(f"sqlite:///{tmp_path / 'repeat.db'}")
    else:
        second_url_context = disposable_postgres_database()
    with second_url_context as second:
        if not isinstance(second, str):
            from scripts.local_postgres import local_connection
            from scripts.provision_runtime_group import provision_runtime_group

            with local_connection(second.url) as conn:
                provision_runtime_group(conn)
            second = second.url
        command.upgrade(make_alembic_config(second), "head")
        assert first == publish_in(second)


def test_missing_nir_has_typed_permanent_code(queue_env):
    enqueue(queue_env)
    engine = queue_env[0]

    class NirRegistry(FixtureRegistry):
        def resolve(self, artifact_id):
            manifest = super().resolve(artifact_id)
            manifest.model_arm = "B_nir"
            return manifest

    worker = InferenceWorker(engine, Settings(), FixtureStorage(), NirRegistry(), FixturePredictor)
    assert worker.run_once()
    with Session(engine) as session:
        job = session.execute(select(JobQueue)).scalar_one()
        assert job.status == "failed" and job.last_error == "input_channel_mismatch"
        assert session.execute(select(func.count()).select_from(AnalysisRun)).scalar_one() == 0


def test_unexpected_inference_error_is_fenced_without_logging_secret(
    queue_env, monkeypatch, caplog
):
    enqueue(queue_env)
    engine = queue_env[0]
    worker = InferenceWorker(
        engine, Settings(), FixtureStorage(), FixtureRegistry(), FixturePredictor
    )

    def fail_infer(*_args):
        raise RuntimeError("secret-test-token")

    monkeypatch.setattr("app.services.inference_worker.infer", fail_infer)
    assert worker.run_once()
    with Session(engine) as session:
        job = session.execute(select(JobQueue)).scalar_one()
        assert job.status == "failed" and job.last_error == "inference_failed"
        assert session.execute(select(func.count()).select_from(AnalysisRun)).scalar_one() == 0
    assert "secret-test-token" not in caplog.text


def test_unloadable_onnx_is_permanent_artifact_error(queue_env, tmp_path):
    from hashlib import sha256
    from uuid import uuid4

    from app.core_adapter.runtime import compute_artifact_identity_sha256, model_manifest
    from app.models.analysis import ModelArtifact
    from app.services.artifact_registry import ArtifactRegistry
    from tests.capture_support import NOW, seed_asset

    content = b"test-only non-onnx model"
    digest = sha256(content).hexdigest()
    (tmp_path / digest).write_bytes(content)
    seed_asset(queue_env[0], digest)
    artifact_id = uuid4()
    fields = dict(
        id=artifact_id,
        family="yolo11n-seg",
        arm_code="A_rgb",
        version_tag="bad",
        runtime_format="onnx",
        precision="fp32",
        sha256=digest,
        secondary_sha256=None,
        artifact_manifest_sha256=digest,
        input_channels=3,
        input_size=640,
        class_map_json={},
        registered_by_user_id=queue_env[2].user_id,
        created_at=NOW,
    )
    fields["artifact_identity_sha256"] = compute_artifact_identity_sha256(
        model_manifest(SimpleNamespace(**fields), tmp_path / digest)
    )
    with queue_env[0].begin() as conn:
        conn.execute(ModelArtifact.__table__.insert().values(**fields))
    enqueue(queue_env, model_artifact_id=artifact_id)
    worker = InferenceWorker(
        queue_env[0], Settings(), FixtureStorage(), ArtifactRegistry(queue_env[0], tmp_path)
    )
    assert worker.run_once()
    with Session(queue_env[0]) as session:
        job = session.execute(select(JobQueue)).scalar_one()
        assert job.status == "failed" and job.last_error == "artifact_unsupported"
        assert session.execute(select(func.count()).select_from(AnalysisRun)).scalar_one() == 0
        assert session.execute(select(func.count()).select_from(RunSeal)).scalar_one() == 0


@pytest.mark.parametrize(
    ("case", "code"),
    [
        ("missing", "artifact_missing"),
        ("checksum", "artifact_checksum_mismatch"),
        ("identity", "artifact_identity_mismatch"),
        ("retired", "artifact_retired"),
        ("unsupported", "artifact_unsupported"),
        ("swapped", "artifact_checksum_mismatch"),
    ],
)
def test_real_registry_failure_matrix(queue_env, tmp_path, case, code):
    from hashlib import sha256
    from uuid import uuid4

    from app.core_adapter.runtime import compute_artifact_identity_sha256, model_manifest
    from app.models.analysis import ModelArtifact
    from app.services.artifact_registry import ArtifactRegistry
    from tests.capture_support import NOW, seed_asset

    engine, _, principal, pair_id, _ = queue_env
    content = b"test-only-model-not-onnx"
    digest = sha256(content).hexdigest()
    seed_asset(engine, digest)
    path = tmp_path / digest
    if case not in {"missing", "checksum"}:
        path.write_bytes(content)
    elif case == "checksum":
        path.write_bytes(b"tampered")
    artifact_id = uuid4()
    fields = dict(
        id=artifact_id,
        family="yolo11n-seg",
        arm_code="A_rgb",
        version_tag="matrix",
        runtime_format="ncnn" if case == "unsupported" else "onnx",
        precision="fp32",
        sha256=digest,
        secondary_sha256=None,
        artifact_manifest_sha256=digest,
        input_channels=3,
        input_size=640,
        class_map_json={},
        registered_by_user_id=principal.user_id,
        created_at=NOW,
        retired_at=NOW if case == "retired" else None,
    )
    fields["artifact_identity_sha256"] = (
        "f" * 64
        if case == "identity"
        else compute_artifact_identity_sha256(model_manifest(SimpleNamespace(**fields), path))
    )
    with engine.begin() as conn:
        conn.execute(ModelArtifact.__table__.insert().values(**fields))
        if case == "retired":
            conn.execute(
                JobQueue.__table__.insert().values(
                    id=uuid4(),
                    run_id=uuid4(),
                    idempotency_key="retired-matrix",
                    request_sha256="e" * 64,
                    image_pair_id=pair_id,
                    model_artifact_id=artifact_id,
                    quantification_paradigm="paradigm_1_end_to_end",
                    runtime_config_json={},
                    config_sha256=EMPTY_CONFIG_SHA256,
                    inference_location="host_api",
                    requested_by_user_id=principal.user_id,
                    status="queued",
                    attempt_count=0,
                    max_attempts=3,
                    lease_generation=0,
                    next_attempt_at_ms=0,
                    created_at=NOW,
                    updated_at=NOW,
                )
            )
    if case != "retired":
        enqueue(queue_env, model_artifact_id=artifact_id)

    class SwappingRegistry(ArtifactRegistry):
        def resolve(self, artifact_id):
            manifest = super().resolve(artifact_id)
            path.write_bytes(b"swapped-after-verify")
            return manifest

    registry_class = SwappingRegistry if case == "swapped" else ArtifactRegistry
    worker = InferenceWorker(engine, Settings(), FixtureStorage(), registry_class(engine, tmp_path))
    assert worker.run_once()
    with Session(engine) as session:
        job = session.execute(select(JobQueue)).scalar_one()
        assert job.status == "failed" and job.last_error == code
        assert session.execute(select(func.count()).select_from(AnalysisRun)).scalar_one() == 0
        assert session.execute(select(func.count()).select_from(RunSeal)).scalar_one() == 0
