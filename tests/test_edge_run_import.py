"""Edge run import: fail-closed by default; success paths use a validator test double."""

import hashlib
import io
import json
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import EdgeRunQualification
from app.core_adapter.grainvision_results import (
    RunManifestValidatorUnavailable,
    RunScienceRejected,
    validate_run_science,
)
from app.domain.storage_contract import BlobIntegrityError
from app.domain.sync_contract import canonical_event, event_digest
from app.models.analysis import ModelArtifact
from app.models.devices import SyncInbox
from app.models.results import AnalysisRun, KernelMeasurement, RunSeal
from app.schemas.edge import EdgeSyncRequest
from app.services.assets import AssetService
from tests.capture_support import NOW
from tests.test_edge_sync import _event, _image, context  # noqa: F401


def test_run_digest_accepts_finite_float_and_rejects_nonfinite():
    payload = {"run_id": str(uuid4()), "score": 0.5}
    assert event_digest("analysis_run_upload", payload) == event_digest(
        "analysis_run_upload",
        json.loads(canonical_event("analysis_run_upload", payload))["payload"],
    )
    with pytest.raises(ValueError):
        event_digest("analysis_run_upload", {"score": float("nan")})


def test_core_manifest_dependency_fails_closed():
    with pytest.raises(RunManifestValidatorUnavailable) as exc:
        validate_run_science({}, [], {})
    assert exc.value.code == "grainvision_core_run_manifest_validator_missing"


def test_run_event_cannot_use_capture_payload():
    with pytest.raises(ValueError):
        EdgeSyncRequest.model_validate(
            {
                "event_type": "analysis_run_upload",
                "idempotency_key": "k",
                "payload_sha256": "a" * 64,
                "payload": {},
            }
        )


# Backend contract verification only. The validator below is a test double, not science.
pytest_plugins = ("tests.capture_support",)
_GOLDEN = Path(__file__).resolve().parents[1] / "fixtures/wg3/kernel-v1-golden-provisional.json"


@pytest.fixture
def imported(context, monkeypatch):  # noqa: F811
    client, app, engine, users, sample, device, other, headers, _ = context
    images = {"rgb": _image("RGB", (40, 90, 120)), "nir": _image("L", 110)}
    hashes = {role: hashlib.sha256(raw).hexdigest() for role, raw in images.items()}
    for role, raw in images.items():
        put = client.put(
            f"/v1/edge/assets/{hashes[role]}?role={role}",
            headers={**headers, "Content-Type": "image/png"},
            content=raw,
        )
        assert put.status_code == 201, put.text
    capture = _event(sample, device, hashes["rgb"], hashes["nir"])
    capture["payload"]["capture_source"] = "pi5_conveyor_v2"
    capture["payload"]["pairing_method"] = "sequential_capture"
    capture["payload_sha256"] = event_digest("capture_pair_upload", capture["payload"])
    synced = client.post("/v1/edge/sync", headers=headers, json=capture)
    assert synced.status_code == 201, synced.text

    weights = b"synthetic-weights"
    digest = hashlib.sha256(weights).hexdigest()
    AssetService(app.state.capture_uow_factory, app.state.blob_store).register(
        io.BytesIO(weights),
        media_type="application/octet-stream",
        first_registered_role="sync_payload",
        expected_sha256=digest,
    )
    artifact_id, identity = uuid4(), "b" * 64
    with Session(engine) as db, db.begin():
        db.add(
            ModelArtifact(
                id=artifact_id,
                family="yolo26n-seg",
                arm_code="A_rgb",
                version_tag="t1",
                runtime_format="onnx",
                precision="fp32",
                sha256=digest,
                artifact_manifest_sha256=digest,
                artifact_identity_sha256=identity,
                input_channels=3,
                input_size=4,
                class_map_json={},
                registered_by_user_id=users["admin"],
                created_at=NOW,
            )
        )
    app.state.settings.edge_run_qualifications.append(
        EdgeRunQualification(
            device_id=device,
            runtime="synthetic-runtime",
            ai_core_version="synthetic-core",
            model_artifact_id=artifact_id,
            model_artifact_identity_sha256=identity,
        )
    )

    run_id = str(uuid4())
    pair = capture["payload"]
    record = json.loads(_GOLDEN.read_text())["record"]
    record.update(
        run_id=run_id,
        kernel_id=f"{run_id}:k1",
        image_pair_id=pair["image_pair_id"],
        sample_id=str(sample),
        session_id=pair["session_id"],
        capture_source="pi5_conveyor_v2",
        inference_location="local_edge_pi5",
        ai_core_version="synthetic-core",
        model_artifact_sha256=digest,
        quantification_paradigm="paradigm_1_end_to_end",
    )
    record["runtime_config"]["config_sha256"] = "c" * 64
    payload = dict(
        run_id=run_id,
        image_pair_id=pair["image_pair_id"],
        model_artifact_id=str(artifact_id),
        model_artifact_sha256=digest,
        model_artifact_identity_sha256=identity,
        runtime="synthetic-runtime",
        ai_core_version="synthetic-core",
        config_sha256="c" * 64,
        rgb_sha256=hashes["rgb"],
        nir_sha256=hashes["nir"],
        calibration_profile_id=None,
        quantification_paradigm="paradigm_1_end_to_end",
        manifest={"fixture": "synthetic"},
        kernels=[record],
        predicted_instances=[],
        summary={},
    )

    def send(changes=None, key="run-1", sender=None):
        body = {**payload, **(changes or {})}
        event = dict(
            event_type="analysis_run_upload",
            idempotency_key=key,
            payload_sha256=event_digest("analysis_run_upload", body),
            payload=body,
        )
        return client.post("/v1/edge/sync", headers=sender or headers, json=event)

    def accept():
        monkeypatch.setattr("app.services.edge_sync.validate_run_science", lambda *a: None)

    return SimpleNamespace(
        client=client,
        app=app,
        engine=engine,
        context=context,
        payload=payload,
        send=send,
        accept=accept,
        digest=digest,
        monkeypatch=monkeypatch,
    )


def _rows(engine):
    with engine.connect() as conn:
        return tuple(
            conn.execute(select(func.count()).select_from(table)).scalar_one()
            for table in (AnalysisRun, KernelMeasurement, RunSeal)
        ) + (
            conn.execute(
                select(func.count()).select_from(SyncInbox).where(SyncInbox.run_id.is_not(None))
            ).scalar_one(),
        )


def test_import_fails_closed_without_core_validator(imported):
    response = imported.send()
    assert response.json()["error"] == "grainvision_core_run_manifest_validator_missing"
    assert _rows(imported.engine) == (0, 0, 0, 0)


def test_import_denials_and_rollback(imported):
    imported.accept()
    _, app, _, _, _, _, other, _, service = imported.context
    _, token = service.issue(other, imported.context[3]["admin"])
    intruder = {"X-Device-ID": str(other), "X-Device-Token": token}
    assert imported.send(sender=intruder).json()["error"] == "edge_runtime_unqualified"
    first = app.state.settings.edge_run_qualifications[0]
    app.state.settings.edge_run_qualifications.append(first.model_copy(update={"device_id": other}))
    assert imported.send(sender=intruder).json()["error"] == "forbidden"
    wrong = imported.send({"model_artifact_identity_sha256": "d" * 64})
    assert wrong.json()["error"] == "edge_runtime_unqualified"
    assert imported.send({"rgb_sha256": "d" * 64}).json()["error"] == "input_hash_mismatch"
    bad = [{**imported.payload["kernels"][0], "model_artifact_sha256": "d" * 64}]
    assert imported.send({"kernels": bad}).json()["error"] == "invalid_result"

    def reject(*_):
        raise RunScienceRejected("synthetic rejection")

    imported.monkeypatch.setattr("app.services.edge_sync.validate_run_science", reject)
    assert imported.send().json()["error"] == "scientific_validation_failed"
    imported.accept()

    def fail(*_):
        raise RuntimeError("synthetic receipt failure")

    with imported.monkeypatch.context() as patch:
        patch.setattr("app.services.edge_sync.sync.insert_inbox", fail)
        with pytest.raises(RuntimeError):
            imported.send()
    store = app.state.blob_store

    def corrupt(digest, *a, **k):
        raise BlobIntegrityError()

    with imported.monkeypatch.context() as patch:
        patch.setattr(store, "open_verified", corrupt)
        assert imported.send().json()["error"] == "asset_missing"
    assert _rows(imported.engine) == (0, 0, 0, 0)


def test_import_seals_replays_conflicts_and_reads_back(imported):
    if imported.engine.dialect.name == "postgresql":
        pytest.skip("Sealed jobless rows cannot be downgraded by the PostgreSQL fixture")
    imported.accept()
    committed = imported.send()
    assert committed.status_code == 201, committed.text
    run_id = imported.payload["run_id"]
    assert committed.json()["run_id"] == run_id
    assert _rows(imported.engine) == (1, 1, 1, 1)
    replay = imported.send()
    assert replay.status_code == 200
    assert replay.json()["receipt_id"] == committed.json()["receipt_id"]
    changed = imported.send({"manifest": {"fixture": "changed"}})
    assert changed.json()["error"] == "idempotency_digest_conflict"
    assert imported.send(key="run-2").json()["error"] == "duplicate_run"
    assert _rows(imported.engine) == (1, 1, 1, 1)
    staff = {"Authorization": "Bearer admin"}
    status = imported.client.get(f"/v1/runs/{run_id}", headers=staff).json()
    assert status["origin"] == "edge_import" and status["job_id"] is None
    assert status["inference_location"] == "local_edge_pi5" and status["sealed"]
    assert run_id in imported.client.get("/v1/runs", headers=staff).text
    headers = imported.context[7]
    assert imported.client.get(f"/v1/edge/runs/{run_id}", headers=headers).status_code == 200
    for suffix in ("kernels", "export.json", "export.csv"):
        got = imported.client.get(f"/v1/runs/{run_id}/{suffix}", headers=staff)
        assert got.status_code == 200, got.text
