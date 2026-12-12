"""Dashboard submission through the HTTP boundary and the real inference worker."""

from __future__ import annotations

import csv
import hashlib
import io
import json
from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import UUID, uuid4

import numpy as np
from sqlalchemy import select, update

import app.services.job_queue as job_queue_module
from app.core_adapter.runtime import compute_config_sha256
from app.models.analysis import CalibrationProfile, JobQueue, ModelArtifact
from app.models.capture import ImagePair
from app.services.artifact_registry import ArtifactRegistry
from app.services.inference_worker import InferenceWorker
from app.services.results import ResultsService
from tests.capture_support import seed_asset, seed_pair
from tests.test_pair_routes import _headers, make_image_bytes

pytest_plugins = ("tests.test_pair_routes",)


class FixturePredictorForSubmission:
    def __init__(self, _manifest):
        pass

    def predict(self, image):
        height, width = image.shape[:2]
        valid = np.zeros((height, width), dtype=np.uint8)
        valid[4:14, 4:14] = 1
        invalid = np.zeros((height, width), dtype=np.uint8)
        invalid[0:5, 20:30] = 1
        chalk = np.zeros((height, width), dtype=np.uint8)
        chalk[5:11, 5:11] = 1
        return [
            SimpleNamespace(
                class_id=0,
                class_name="milled_grain",
                confidence=0.9,
                bbox_xyxy_px=[4, 4, 14, 14],
                mask=valid,
            ),
            SimpleNamespace(
                class_id=0,
                class_name="milled_grain",
                confidence=0.8,
                bbox_xyxy_px=[20, 0, 30, 5],
                mask=invalid,
            ),
            SimpleNamespace(
                class_id=1,
                class_name="chalky_region",
                confidence=0.7,
                bbox_xyxy_px=[5, 5, 11, 11],
                mask=chalk,
            ),
        ]


def _artifact(context, arm_code="A_rgb"):
    content = b"test-only-registry-artifact" + arm_code.encode()
    digest = hashlib.sha256(content).hexdigest()
    root = context["tmp_path"] / "artifacts"
    root.mkdir(exist_ok=True)
    (root / digest).write_bytes(content)
    seed_asset(context["engine"], digest)
    context["app"].state.settings.artifact_root = root
    return ArtifactRegistry(context["engine"], root).register(
        registered_by_user_id=context["users"]["admin"],
        family="yolo11n-seg",
        arm_code=arm_code,
        version_tag=f"submission-{arm_code}",
        runtime_format="onnx",
        precision="fp32",
        sha256=digest,
        secondary_sha256=None,
        artifact_manifest_sha256=digest,
        input_channels=3,
        input_size=640,
        class_map_json={},
    )


def _body(pair_id, artifact_id, key="submission"):
    return {
        "idempotency_key": key,
        "image_pair_id": str(pair_id),
        "model_artifact_id": str(artifact_id),
        "quantification_paradigm": "paradigm_1_end_to_end",
        "runtime_config": {},
    }


def test_dashboard_submit_and_worker(pair_route_context):
    context = pair_route_context
    client = context["client"]
    assert client.get("/v1/runs", headers=_headers("admin")).json()["items"] == []
    sample = client.post(
        "/v1/samples",
        headers=_headers("admin"),
        json={
            "sample_id": str(uuid4()),
            "sample_code": "RUN-CONSUMER",
            "is_pilot": True,
        },
    )
    assert sample.status_code == 201, sample.text
    session = client.post(
        "/v1/sessions",
        headers=_headers("admin"),
        json={
            "session_id": str(uuid4()),
            "sample_id": sample.json()["sample_id"],
            "capture_source": "dataset_replay",
            "started_at": datetime.now(UTC).isoformat(),
        },
    )
    assert session.status_code == 201, session.text
    rgb = make_image_bytes(size=(40, 24))
    nir = make_image_bytes(mode="L", size=(40, 24), color=120)
    manifest = b'{"dataset":"test-only"}'
    metadata = {
        "frame_index": 0,
        "captured_at": datetime.now(UTC).isoformat(),
        "pairing_method": "sequential_capture",
        "rgb_sha256": hashlib.sha256(rgb).hexdigest(),
        "nir_sha256": hashlib.sha256(nir).hexdigest(),
        "source_manifest_sha256": hashlib.sha256(manifest).hexdigest(),
    }
    pair = client.post(
        f"/v1/sessions/{session.json()['session_id']}/pairs",
        headers=_headers("admin"),
        files={
            "rgb": ("rgb.png", rgb, "image/png"),
            "nir": ("nir.png", nir, "image/png"),
            "manifest": ("manifest.json", manifest, "application/json"),
        },
        data={"metadata": json.dumps(metadata)},
    )
    assert pair.status_code == 201, pair.text
    assert pair.json()["qc_report"]["genuine"] is False
    artifact_id = _artifact(context)
    body = _body(pair.json()["image_pair_id"], artifact_id)
    assert client.post("/v1/runs", json=body).status_code == 401
    configured_engine = context["app"].state.db_engine
    context["app"].state.db_engine = None
    try:
        unavailable = client.post("/v1/runs", headers=_headers("admin"), json=body)
        assert (
            unavailable.status_code == 503 and unavailable.json()["error"] == "service_unavailable"
        )
    finally:
        context["app"].state.db_engine = configured_engine
    created = client.post("/v1/runs", headers=_headers("admin"), json=body)
    assert created.status_code == 202, created.text
    run_id = created.json()["run_id"]
    assert created.json()["status"] == "queued"
    assert client.get(f"/v1/runs/{run_id}", headers=_headers("admin")).json()["sealed"] is False
    replay = client.post("/v1/runs", headers=_headers("admin"), json=body)
    assert replay.status_code == 202 and replay.json() == created.json()
    changed = client.post(
        "/v1/runs",
        headers=_headers("admin"),
        json={**body, "runtime_config": {"conf_threshold": 0.5}},
    )
    assert changed.status_code == 409 and changed.json()["error"] == "idempotency_key_reuse"
    with context["engine"].connect() as conn:
        digest = conn.execute(
            select(JobQueue.config_sha256).where(JobQueue.run_id == UUID(run_id))
        ).scalar_one()
        assert digest == compute_config_sha256({})
    worker = InferenceWorker(
        context["engine"],
        context["app"].state.settings,
        context["app"].state.blob_store,
        ArtifactRegistry(context["engine"], context["app"].state.settings.artifact_root),
        FixturePredictorForSubmission,
    )
    assert worker.run_once()
    status = client.get(f"/v1/runs/{run_id}", headers=_headers("admin"))
    assert status.status_code == 200 and status.json()["sealed"] is True
    assert status.json()["failure_code"] is None
    assert client.get("/v1/runs", headers=_headers("admin")).json()["items"][0]["run_id"] == run_id
    kernels = client.get(f"/v1/runs/{run_id}/kernels", headers=_headers("admin"))
    assert kernels.status_code == 200
    assert len(kernels.json()["items"]) == 2
    assert {item["measurement_validity"] for item in kernels.json()["items"]} == {
        "valid",
        "invalid_geometry",
    }
    invalid_kernel = next(
        item for item in kernels.json()["items"] if item["measurement_validity"] != "valid"
    )
    assert invalid_kernel["r_chalk"] is None and invalid_kernel["chalky_pixels"] is None
    sweep = client.get(f"/v1/runs/{run_id}/sweep", headers=_headers("admin"))
    assert sweep.status_code == 200
    assert sweep.json()["points"]
    assert sweep.json()["eligible_valid_kernel_count"] == 1
    manifest_response = client.get(f"/v1/runs/{run_id}/manifest", headers=_headers("admin"))
    assert manifest_response.status_code == 200
    for format in ("json", "csv"):
        response = client.get(f"/v1/runs/{run_id}/export.{format}", headers=_headers("admin"))
        assert response.status_code == 200
        assert response.headers["etag"].strip('"') == hashlib.sha256(response.content).hexdigest()
        if format == "json":
            assert len(response.json()["kernels"]) == 2
        else:
            assert len(list(csv.DictReader(io.StringIO(response.text)))) == 2
    asset_path = manifest_response.json()["assets"]["rgb"]
    assert client.get(asset_path, headers=_headers("admin")).content == rgb
    assert client.get(asset_path).status_code == 401
    with context["engine"].begin() as conn:
        conn.execute(
            update(ModelArtifact)
            .where(ModelArtifact.id == artifact_id)
            .values(retired_at=datetime.now(UTC))
        )
    replay = client.post("/v1/runs", headers=_headers("admin"), json=body)
    assert replay.status_code == 202 and replay.json()["job_id"] == created.json()["job_id"]


def test_operator_submission_ownership(pair_route_context):
    context = pair_route_context
    artifact_id = _artifact(context)
    with context["engine"].connect() as conn:
        pair_id = conn.execute(
            select(ImagePair.id).where(ImagePair.session_id == context["replay_session"])
        ).scalar_one_or_none()
    if pair_id is None:
        from tests.capture_support import seed_pair

        seed_asset(context["engine"])
        pair_id = seed_pair(
            context["engine"], context["replay_session"], user_id=context["users"]["admin"]
        )
    response = context["client"].post(
        "/v1/runs", headers=_headers("other_operator"), json=_body(pair_id, artifact_id, "denied")
    )
    assert response.status_code == 403 and response.json()["error"] == "forbidden"
    own_pair = seed_pair(
        context["engine"], context["op_session"], user_id=context["users"]["operator"]
    )
    own = context["client"].post(
        "/v1/runs", headers=_headers("operator"), json=_body(own_pair, artifact_id, "own")
    )
    assert own.status_code == 202, own.text


def test_artifact_server_faults_and_access_order(pair_route_context, monkeypatch):
    context = pair_route_context
    seed_asset(context["engine"])
    pair_id = seed_pair(
        context["engine"], context["replay_session"], user_id=context["users"]["admin"]
    )
    artifact_id = _artifact(context)
    client = context["client"]
    unknown = client.post(
        "/v1/runs", headers=_headers("admin"), json=_body(pair_id, uuid4(), "unknown")
    )
    assert unknown.status_code == 422 and unknown.json()["error"] == "invalid_job_request"
    root = context["app"].state.settings.artifact_root
    artifact_file = next(root.iterdir())
    artifact_file.unlink()
    denied = client.post(
        "/v1/runs", headers=_headers("other_operator"), json=_body(pair_id, artifact_id, "foreign")
    )
    assert denied.status_code == 403
    missing = client.post(
        "/v1/runs", headers=_headers("admin"), json=_body(pair_id, artifact_id, "missing")
    )
    assert missing.status_code == 503 and missing.json()["error"] == "service_unavailable"
    assert str(root) not in missing.text
    artifact_file.write_bytes(b"corrupt")
    mismatch = client.post(
        "/v1/runs", headers=_headers("admin"), json=_body(pair_id, artifact_id, "mismatch")
    )
    assert mismatch.status_code == 503 and mismatch.json()["error"] == "service_unavailable"
    monkeypatch.setattr(
        ArtifactRegistry, "_verify_file", lambda *_: (_ for _ in ()).throw(OSError("private path"))
    )
    os_error = client.post(
        "/v1/runs", headers=_headers("admin"), json=_body(pair_id, artifact_id, "oserror")
    )
    assert os_error.status_code == 503 and "private path" not in os_error.text


def test_paradigm_two_and_nir_gate(pair_route_context, monkeypatch):
    context = pair_route_context
    rgb = seed_asset(context["engine"])
    nir = seed_asset(context["engine"], "b" * 64)
    pair_id = seed_pair(
        context["engine"],
        context["replay_session"],
        rgb_sha256=rgb,
        nir_sha256=nir,
        user_id=context["users"]["admin"],
    )
    no_nir_pair = seed_pair(
        context["engine"], context["op_session"], user_id=context["users"]["admin"]
    )
    artifact_id = _artifact(context)
    calibration_id = uuid4()
    with context["engine"].begin() as conn:
        conn.execute(
            CalibrationProfile.__table__.insert().values(
                id=calibration_id,
                version_tag="submission-test",
                image_width_px=40,
                image_height_px=24,
                px_per_mm=1.0,
                reprojection_rms_px=0.1,
                nir_chalky_polarity="darker",
                nir_clear_min=180,
                nir_clear_max=200,
                nir_chalky_min=20,
                nir_chalky_max=40,
                is_valid=True,
                calibrated_at=datetime.now(UTC),
                created_at=datetime.now(UTC),
            )
        )
    client = context["client"]
    base = {
        **_body(pair_id, artifact_id, "p2"),
        "quantification_paradigm": "paradigm_2_modular_nir",
        "calibration_profile_id": str(calibration_id),
    }
    rejected = client.post("/v1/runs", headers=_headers("admin"), json=base)
    assert rejected.status_code == 422
    assert rejected.json()["error"] == "calibration_reference_unavailable"
    legacy = {**base, "idempotency_key": "accepted-before-reference-gate"}
    original_gate = job_queue_module.validate_calibration_reference
    monkeypatch.setattr(job_queue_module, "validate_calibration_reference", lambda *_: None)
    accepted = client.post("/v1/runs", headers=_headers("admin"), json=legacy)
    assert accepted.status_code == 202
    monkeypatch.setattr(job_queue_module, "validate_calibration_reference", original_gate)
    replay = client.post("/v1/runs", headers=_headers("admin"), json=legacy)
    assert replay.status_code == 202 and replay.json() == accepted.json()
    no_nir = client.post(
        "/v1/runs",
        headers=_headers("admin"),
        json={**base, "image_pair_id": str(no_nir_pair), "idempotency_key": "p2-no-nir"},
    )
    assert no_nir.status_code == 422
    assert no_nir.json()["error"] == "invalid_job_request"
    nir_artifact_id = _artifact(context, "B_nir")
    nir_arm = client.post(
        "/v1/runs",
        headers=_headers("admin"),
        json=_body(no_nir_pair, nir_artifact_id, "nir-arm"),
    )
    assert nir_arm.status_code == 422


def test_failed_worker_exposes_only_safe_failure_code(pair_route_context):
    context = pair_route_context
    rgb = make_image_bytes()
    digest = hashlib.sha256(rgb).hexdigest()
    seed_asset(context["engine"], digest)
    pair_id = seed_pair(
        context["engine"],
        context["replay_session"],
        rgb_sha256=digest,
        user_id=context["users"]["admin"],
    )
    context["app"].state.blob_store.put(io.BytesIO(rgb), expected_sha256=digest)
    artifact_id = _artifact(context)
    body = _body(pair_id, artifact_id, "failure")
    client = context["client"]
    invalid = client.post(
        "/v1/runs",
        headers=_headers("admin"),
        json={
            **body,
            "runtime_config": {"config_sha256": "client-controlled"},
        },
    )
    assert invalid.status_code == 422
    created = client.post("/v1/runs", headers=_headers("admin"), json=body)
    assert created.status_code == 202, created.text

    class BrokenPredictor:
        def __init__(self, _manifest):
            pass

        def predict(self, _image):
            raise RuntimeError("secret path /private/model.onnx")

    worker = InferenceWorker(
        context["engine"],
        context["app"].state.settings,
        context["app"].state.blob_store,
        ArtifactRegistry(context["engine"], context["app"].state.settings.artifact_root),
        BrokenPredictor,
    )
    assert worker.run_once()
    run_id = created.json()["run_id"]
    status = client.get(f"/v1/runs/{run_id}", headers=_headers("admin"))
    assert status.status_code == 200
    assert status.json()["failure_code"] == "inference_failed"
    assert "secret" not in status.text and "/private/" not in status.text
    history = client.get("/v1/runs", headers=_headers("admin")).json()["items"]
    assert history[0]["failure_code"] == "inference_failed"
    assert "secret" not in json.dumps(history)


def test_failure_code_allow_list():
    for code in ("lease_expired", "mask_too_large"):
        job = SimpleNamespace(
            run_id=uuid4(),
            id=uuid4(),
            image_pair_id=uuid4(),
            status="failed",
            created_at=datetime.now(UTC),
            finished_at=datetime.now(UTC),
            last_error=code,
            inference_location="host_api",
        )
        assert ResultsService._status(job, None).failure_code == code
