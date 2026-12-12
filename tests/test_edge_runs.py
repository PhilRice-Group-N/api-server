"""Provisional hybrid bridge device enqueue and readback."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.domain.sync_contract import event_digest
from app.models.analysis import CalibrationProfile, JobQueue, ModelArtifact
from app.services.artifact_registry import ArtifactRegistry
from app.services.inference_worker import InferenceWorker
from tests.capture_support import seed_asset, seed_pair, seed_session
from tests.test_edge_sync import _event, _image
from tests.test_pair_routes import _headers
from tests.test_run_submission import FixturePredictorForSubmission, _artifact, _body

pytest_plugins = ("tests.test_edge_sync",)


def _setup(context, tmp_path):
    client, app, engine, users, sample, device, other, headers, service = context
    rgb = _image("RGB", (40, 90, 120))
    digest = hashlib.sha256(rgb).hexdigest()
    assert (
        client.put(
            f"/v1/edge/assets/{digest}?role=rgb",
            headers={**headers, "Content-Type": "image/png"},
            content=rgb,
        ).status_code
        == 201
    )
    session = seed_session(
        engine,
        sample,
        device_id=device,
        device_creator_id=device,
        capture_source="pi5_conveyor_v2",
    )
    pair = seed_pair(engine, session, rgb_sha256=digest, user_id=None, device_id=device)
    artifact = _artifact({"tmp_path": tmp_path, "engine": engine, "app": app, "users": users})
    return pair, artifact


def test_enqueue_worker_and_readback(context, tmp_path):
    client, app, engine, users, sample, device, other, headers, service = context
    pair, artifact = _setup(context, tmp_path)
    body = _body(pair, artifact)
    created = client.post("/v1/edge/runs", headers=headers, json=body)
    assert created.status_code == 202, created.text
    run_id = created.json()["run_id"]
    with Session(engine) as session:
        job = session.execute(select(JobQueue).where(JobQueue.run_id == UUID(run_id))).scalar_one()
        assert job.requested_by_device_id == device
        assert job.inference_location == "hybrid_host_api"
    queued = client.get(f"/v1/edge/runs/{run_id}", headers=headers)
    assert queued.status_code == 200
    assert queued.headers["cache-control"] == "private, no-store"
    assert queued.json()["result"] is None
    worker = InferenceWorker(
        engine,
        app.state.settings,
        app.state.blob_store,
        ArtifactRegistry(engine, app.state.settings.artifact_root),
        FixturePredictorForSubmission,
    )
    assert worker.run_once()
    sealed = client.get(f"/v1/edge/runs/{run_id}?projection=summary", headers=headers)
    assert sealed.status_code == 200, sealed.text
    data = sealed.json()
    assert data["sealed"] is True
    assert data["inference_location"] == "hybrid_host_api"
    assert data["result"]["manifest"]["inference_location"] == "hybrid_host_api"
    assert len(data["result"]["kernels"]["items"]) == 2
    assert "assets" not in str(data)
    replay = client.post("/v1/edge/runs", headers=headers, json=body)
    assert replay.status_code == 202
    assert replay.json()["run_id"] == run_id
    assert replay.json()["job_id"] == created.json()["job_id"]
    _, other_token = service.issue(other, users["admin"])
    other_headers = {"X-Device-ID": str(other), "X-Device-Token": other_token}
    assert (
        client.get(f"/v1/edge/runs/{run_id}", headers=other_headers).json()["error"] == "not_found"
    )
    with engine.connect() as conn:
        assert conn.execute(select(func.count()).select_from(JobQueue)).scalar_one() == 1
    changed = client.post(
        "/v1/edge/runs", headers=headers, json={**body, "runtime_config": {"conf_threshold": 0.5}}
    )
    assert changed.status_code == 409
    assert changed.json()["error"] == "idempotency_key_reuse"
    assert client.get(f"/v1/edge/runs/{run_id}", headers={}).status_code == 401
    assert client.post("/v1/edge/runs", json=body).status_code == 401
    assert (
        client.get(
            f"/v1/edge/runs/{run_id}", headers={**headers, "X-Device-Token": "bad"}
        ).status_code
        == 401
    )
    credential_id, token = service.issue(device, users["admin"])
    service.revoke(device, credential_id, users["admin"])
    revoked = {"X-Device-ID": str(device), "X-Device-Token": token}
    assert client.get(f"/v1/edge/runs/{run_id}", headers=revoked).status_code == 401
    assert client.post("/v1/edge/runs", headers=revoked, json=body).status_code == 401


def test_eligibility_and_artifact_order(context, tmp_path):
    client, app, engine, users, sample, device, other, headers, service = context
    pair, artifact = _setup(context, tmp_path)
    seed_asset(engine)
    foreign_session = seed_session(
        engine, sample, device_id=other, device_creator_id=other, capture_source="pi5_conveyor_v2"
    )
    foreign = seed_pair(engine, foreign_session, user_id=None, device_id=other)
    denied = client.post("/v1/edge/runs", headers=headers, json=_body(foreign, uuid4()))
    assert denied.status_code == 404 and denied.json()["error"] == "not_found"
    assert client.get(f"/v1/edge/runs/{uuid4()}", headers=headers).status_code == 404
    replay_session = seed_session(engine, sample, device_id=device, device_creator_id=device)
    replay_pair = seed_pair(engine, replay_session, user_id=None, device_id=device)
    assert (
        client.post("/v1/edge/runs", headers=headers, json=_body(replay_pair, artifact)).json()[
            "error"
        ]
        == "capture_source_ineligible"
    )
    staff_session = seed_session(engine, sample, user_id=users["admin"])
    staff_pair = seed_pair(engine, staff_session, user_id=users["admin"])
    assert (
        client.post("/v1/edge/runs", headers=headers, json=_body(staff_pair, artifact)).status_code
        == 404
    )
    staff_run = client.post("/v1/runs", headers=_headers("admin"), json=_body(staff_pair, artifact))
    assert staff_run.status_code == 202
    assert (
        client.get(f"/v1/edge/runs/{staff_run.json()['run_id']}", headers=headers).json()["error"]
        == "not_found"
    )
    rejected = client.post(
        "/v1/edge/runs",
        headers=headers,
        json={
            **_body(pair, artifact, "missing-cal"),
            "calibration_profile_id": str(uuid4()),
        },
    )
    assert rejected.status_code == 422 and rejected.json()["error"] == "invalid_job_request"
    calibration_id = uuid4()
    with engine.begin() as conn:
        conn.execute(
            CalibrationProfile.__table__.insert().values(
                id=calibration_id,
                device_id=other,
                version_tag="foreign-edge-test",
                image_width_px=40,
                image_height_px=24,
                is_valid=True,
                calibrated_at=datetime.now(UTC),
                created_at=datetime.now(UTC),
            )
        )
    rejected = client.post(
        "/v1/edge/runs",
        headers=headers,
        json={
            **_body(pair, artifact, "foreign-cal"),
            "calibration_profile_id": str(calibration_id),
        },
    )
    assert rejected.status_code == 422 and rejected.json()["error"] == "invalid_job_request"
    unknown = client.post("/v1/edge/runs", headers=headers, json=_body(pair, uuid4(), "unknown"))
    assert unknown.status_code == 422
    missing = next(app.state.settings.artifact_root.iterdir())
    missing.unlink()
    assert (
        client.post(
            "/v1/edge/runs", headers=headers, json=_body(pair, artifact, "missing")
        ).status_code
        == 503
    )
    with engine.begin() as conn:
        conn.execute(
            ModelArtifact.__table__.update()
            .where(ModelArtifact.id == artifact)
            .values(retired_at=datetime.now(UTC))
        )
    assert (
        client.post(
            "/v1/edge/runs", headers=headers, json=_body(pair, artifact, "retired")
        ).status_code
        == 422
    )


def test_synced_pair_is_eligible(context, tmp_path):
    """Real upload + /v1/edge/sync, not a seeded pair."""
    client, app, engine, users, sample, device, other, headers, service = context
    artifact = _artifact({"tmp_path": tmp_path, "engine": engine, "app": app, "users": users})
    rgb = _image("RGB", (40, 90, 120))
    digest = hashlib.sha256(rgb).hexdigest()
    client.put(
        f"/v1/edge/assets/{digest}?role=rgb",
        headers={**headers, "Content-Type": "image/png"},
        content=rgb,
    )
    event = _event(sample, device, digest)
    event["payload"]["capture_source"] = "pi5_conveyor_v2"
    event["payload_sha256"] = event_digest(event["event_type"], event["payload"])
    synced = client.post("/v1/edge/sync", headers=headers, json=event)
    assert synced.status_code == 201, synced.text
    pair = UUID(event["payload"]["image_pair_id"])
    created = client.post("/v1/edge/runs", headers=headers, json=_body(pair, artifact))
    assert created.status_code == 202, created.text
    paths = client.get("/openapi.json").json()["paths"]
    for path, method in (("/v1/edge/runs", "post"), ("/v1/edge/runs/{run_id}", "get")):
        assert paths[path][method]["security"] == [{"DeviceID": [], "DeviceToken": []}]
