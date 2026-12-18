"""Dual-engine receipt, quarantine, and device boundary coverage."""

from __future__ import annotations

import hashlib
import io
import json
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy import func, select

from app.config import EdgeRunQualification, Settings
from app.domain.sync_contract import canonical_event, event_digest
from app.main import create_app
from app.models.capture import CaptureSession, ImagePair
from app.models.devices import SyncConflict, SyncInbox
from app.models.identity import User
from app.services.device_credentials import DeviceCredentialService
from tests.capture_support import NOW, seed_device, seed_sample, seed_users
from tests.test_capture_routes import SyntheticVerifier

pytest_plugins = ("tests.capture_support",)


def _image(mode: str, color) -> bytes:
    buffer = io.BytesIO()
    Image.new(mode, (4, 4), color).save(buffer, format="PNG")
    return buffer.getvalue()


@pytest.fixture
def context(owner_engine):
    users = seed_users(owner_engine)
    sample = seed_sample(owner_engine, users["admin"])
    device = seed_device(owner_engine, users["admin"])
    other = seed_device(owner_engine, users["admin"])
    with owner_engine.connect() as conn:
        subjects = {
            role: conn.execute(select(User.auth_user_id).where(User.id == uid)).scalar_one()
            for role, uid in users.items()
        }
    app = create_app(
        Settings(
            _env_file=None,
            env="test",
            database_url=owner_engine.url.render_as_string(hide_password=False),
            device_secret_pepper="synthetic-test-pepper",
            sole_admin_auth_user_id=subjects["admin"],
        )
    )
    app.state.token_verifier = SyntheticVerifier(subjects)
    service = DeviceCredentialService(owner_engine, "synthetic-test-pepper")
    _, token = service.issue(device, users["admin"])
    headers = {"X-Device-ID": str(device), "X-Device-Token": token}
    with TestClient(app) as client:
        yield client, app, owner_engine, users, sample, device, other, headers, service


def _event(sample, device, rgb, nir=None):
    payload = dict(
        session_id=str(uuid4()),
        sample_id=str(sample),
        device_id=str(device),
        capture_source="dataset_replay",
        session_started_at=NOW.isoformat().replace("+00:00", "Z"),
        image_pair_id=str(uuid4()),
        frame_index=0,
        captured_at=None,
        pairing_method="sequential_capture",
        camera_telemetry={"gain": 2, "label": "é"},
        rgb_sha256=rgb,
        nir_sha256=nir,
    )
    return dict(
        event_type="capture_pair_upload",
        idempotency_key="key-1",
        payload_sha256=event_digest("capture_pair_upload", payload),
        payload=payload,
    )


def test_run_import_requires_server_qualification_and_core_validator(context):
    client, app, engine, _, _, device, _, headers, _ = context
    artifact_id = uuid4()
    payload = dict(
        run_id=str(uuid4()),
        image_pair_id=str(uuid4()),
        model_artifact_id=str(artifact_id),
        model_artifact_sha256="a" * 64,
        model_artifact_identity_sha256="b" * 64,
        runtime="synthetic-runtime",
        ai_core_version="gv-kernel-v1.0",
        config_sha256="c" * 64,
        rgb_sha256="d" * 64,
        nir_sha256=None,
        calibration_profile_id=None,
        quantification_paradigm="paradigm_1_end_to_end",
        manifest={},
        kernels=[],
        predicted_instances=[],
        summary={},
    )
    event = dict(
        event_type="analysis_run_upload",
        idempotency_key="run-1",
        payload_sha256=event_digest("analysis_run_upload", payload),
        payload=payload,
    )
    denied = client.post("/v1/edge/sync", headers=headers, json=event)
    assert denied.status_code == 403, denied.text
    assert denied.json()["error"] == "edge_runtime_unqualified"
    duplicate = json.dumps(event).replace(
        '"runtime": "synthetic-runtime"',
        '"runtime": "synthetic-runtime", "runtime": "synthetic-runtime"',
    )
    ambiguous = client.post(
        "/v1/edge/sync",
        headers={**headers, "Content-Type": "application/json"},
        content=duplicate,
    )
    assert ambiguous.status_code == 422
    assert ambiguous.json()["error"] == "invalid_run_json"
    app.state.settings.edge_run_qualifications.append(
        EdgeRunQualification(
            device_id=device,
            runtime="synthetic-runtime",
            ai_core_version="gv-kernel-v1.0",
            model_artifact_id=artifact_id,
            model_artifact_identity_sha256="b" * 64,
        )
    )
    unavailable = client.post("/v1/edge/sync", headers=headers, json=event)
    assert unavailable.status_code == 403, unavailable.text  # pair is not this device's
    with engine.connect() as conn:
        assert conn.execute(select(func.count()).select_from(SyncInbox)).scalar_one() == 0


def test_commit_replay_conflict_and_immutability(context):
    client, app, engine, users, sample, device, _, headers, _ = context
    rgb = _image("RGB", (40, 90, 120))
    nir = _image("L", 110)
    rgb_hash = hashlib.sha256(rgb).hexdigest()
    nir_hash = hashlib.sha256(nir).hexdigest()
    for role, raw, digest in (("rgb", rgb, rgb_hash), ("nir", nir, nir_hash)):
        uploaded = client.put(
            f"/v1/edge/assets/{digest}?role={role}",
            headers={**headers, "Content-Type": "image/png"},
            content=raw,
        )
        assert uploaded.status_code == 201, uploaded.text
        assert (
            client.put(
                f"/v1/edge/assets/{digest}?role={role}",
                headers={**headers, "Content-Type": "image/png"},
                content=raw,
            ).status_code
            == 200
        )
    assert (
        client.put(
            f"/v1/edge/assets/{'a' * 64}?role=rgb",
            headers={**headers, "Content-Type": "image/png"},
            content=rgb,
        ).json()["error"]
        == "hash_mismatch"
    )
    assert client.get("/v1/edge/samples", headers=headers).json()["items"][0]["sample_id"] == str(
        sample
    )
    event = _event(sample, device, rgb_hash, nir_hash)
    committed = client.post("/v1/edge/sync", headers=headers, json=event)
    assert committed.status_code == 201, committed.text
    receipt = committed.json()
    assert receipt["status"] == "committed"
    assert receipt["durable_commit_verified"] and receipt["assets_checksum_verified"]
    replay = client.post("/v1/edge/sync", headers=headers, json=event)
    assert replay.status_code == 200, replay.text
    assert replay.json()["receipt_id"] == receipt["receipt_id"]
    assert replay.json()["image_pair_id"] == receipt["image_pair_id"]
    changed = json.loads(json.dumps(event))
    changed["payload"]["camera_telemetry"] = {"gain": 3}
    changed["payload_sha256"] = event_digest(changed["event_type"], changed["payload"])
    for _ in range(2):
        conflict = client.post("/v1/edge/sync", headers=headers, json=changed)
        assert conflict.status_code == 409, conflict.text
        assert conflict.json()["error"] == "idempotency_digest_conflict"
    with engine.connect() as conn:
        assert conn.execute(select(func.count()).select_from(SyncInbox)).scalar_one() == 1
        assert conn.execute(select(func.count()).select_from(SyncConflict)).scalar_one() == 1
        assert conn.execute(select(func.count()).select_from(ImagePair)).scalar_one() == 1
        assert conn.execute(select(func.count()).select_from(CaptureSession)).scalar_one() == 1
        assert conn.execute(select(SyncConflict.received_payload_asset_sha256)).scalar_one()
    assert (
        client.post(
            "/v1/edge/sync", headers=headers, json={**event, "idempotency_key": "key-2"}
        ).json()["error"]
        == "immutable_record"
    )
    for role in ("admin", "researcher"):
        viewed = client.get("/v1/sync-conflicts", headers={"Authorization": f"Bearer {role}"})
        assert viewed.status_code == 200, viewed.text
        assert set(viewed.json()["items"][0]) == {
            "id",
            "device_id",
            "idempotency_key",
            "expected_payload_sha256",
            "received_payload_sha256",
            "received_at",
            "resolution",
        }
        assert "gain" not in viewed.text and "synthetic-test-pepper" not in viewed.text
    for role in ("operator", "evaluator"):
        assert (
            client.get(
                "/v1/sync-conflicts", headers={"Authorization": f"Bearer {role}"}
            ).status_code
            == 403
        )
    assert client.get("/v1/sync-conflicts", headers=headers).status_code == 401
    assert client.get("/v1/sync-conflicts").status_code == 401


def test_rejections_leave_no_receipt(context):
    client, app, engine, users, sample, device, other, headers, service = context
    event = _event(sample, device, "a" * 64)
    invalid = {**event, "payload_sha256": "b" * 64}
    assert (
        client.post("/v1/edge/sync", headers=headers, json=invalid).json()["error"]
        == "payload_digest_mismatch"
    )
    assert (
        client.post("/v1/edge/sync", headers=headers, json={**event, "event_type": "other"}).json()[
            "error"
        ]
        == "unsupported_event_type"
    )
    assert (
        client.post("/v1/edge/sync", headers=headers, json=event).json()["error"]
        == "missing_dependency"
    )
    unknown = json.loads(json.dumps(event))
    unknown["payload"]["sample_id"] = str(uuid4())
    unknown["payload_sha256"] = event_digest("capture_pair_upload", unknown["payload"])
    assert (
        client.post("/v1/edge/sync", headers=headers, json=unknown).json()["error"]
        == "missing_dependency"
    )
    spoofed = json.loads(json.dumps(event))
    spoofed["payload"]["device_id"] = str(other)
    spoofed["payload_sha256"] = event_digest("capture_pair_upload", spoofed["payload"])
    assert client.post("/v1/edge/sync", headers=headers, json=spoofed).status_code == 403
    with engine.connect() as conn:
        assert conn.execute(select(func.count()).select_from(SyncInbox)).scalar_one() == 0
        assert conn.execute(select(func.count()).select_from(ImagePair)).scalar_one() == 0
    credential_id = service.verify(device, headers["X-Device-Token"], None).credential_id
    service.revoke(device, credential_id, users["admin"])
    assert client.post("/v1/edge/sync", headers=headers, json=event).status_code == 401


def test_canonical_vector():
    from pathlib import Path

    vector = json.loads(
        (Path(__file__).parent / "contracts" / "edge_sync_vectors.json").read_text()
    )
    assert (
        canonical_event(vector["event_type"], vector["payload"]).decode()
        == vector["canonical_json"]
    )
    assert event_digest(vector["event_type"], vector["payload"]) == vector["payload_sha256"]
    assert vector["receipt"]["payload_sha256"] == vector["payload_sha256"]


def test_edge_run_canonical_vector_and_nonfinite_rejection():
    from pathlib import Path

    vector = json.loads((Path(__file__).parent / "contracts" / "edge_run_vectors.json").read_text())
    assert (
        canonical_event(vector["event_type"], vector["payload"]).decode()
        == vector["canonical_json"]
    )
    assert event_digest(vector["event_type"], vector["payload"]) == vector["payload_sha256"]
    nonfinite = json.loads(json.dumps(vector["payload"]))
    nonfinite["summary"]["fraction"] = float("nan")
    with pytest.raises(ValueError):
        canonical_event(vector["event_type"], nonfinite)


def test_concurrent_same_key_and_crash_retry(context, monkeypatch):
    client, app, engine, users, sample, device, _, headers, _ = context
    rgb = _image("RGB", (50, 100, 150))
    digest = hashlib.sha256(rgb).hexdigest()
    assert (
        client.put(
            f"/v1/edge/assets/{digest}?role=rgb",
            headers={**headers, "Content-Type": "image/png"},
            content=rgb,
        ).status_code
        == 201
    )
    event = _event(sample, device, digest)
    from app.repositories import sync as sync_repo

    original = sync_repo.insert_inbox

    def crash(conn, values):
        raise RuntimeError("fault before inbox")

    monkeypatch.setattr(sync_repo, "insert_inbox", crash)
    with pytest.raises(RuntimeError, match="fault before inbox"):
        client.post("/v1/edge/sync", headers=headers, json=event)
    with engine.connect() as conn:
        assert conn.execute(select(func.count()).select_from(SyncInbox)).scalar_one() == 0
        assert conn.execute(select(func.count()).select_from(ImagePair)).scalar_one() == 0
    monkeypatch.setattr(sync_repo, "insert_inbox", original)

    def submit(body):
        return client.post("/v1/edge/sync", headers=headers, json=body)

    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(submit, [event] * 3))
    assert sorted(r.status_code for r in results) == [200, 200, 201], [r.text for r in results]
    ids = {r.json()["receipt_id"] for r in results}
    assert len(ids) == 1
    changed = json.loads(json.dumps(event))
    changed["payload"]["camera_telemetry"] = {"gain": 5}
    changed["payload_sha256"] = event_digest("capture_pair_upload", changed["payload"])
    with ThreadPoolExecutor(max_workers=2) as pool:
        conflicts = list(pool.map(submit, [changed, changed]))
    assert [r.status_code for r in conflicts] == [409, 409], [r.text for r in conflicts]
    with engine.connect() as conn:
        assert conn.execute(select(func.count()).select_from(SyncInbox)).scalar_one() == 1
        assert conn.execute(select(func.count()).select_from(SyncConflict)).scalar_one() == 1


def test_other_device_session_is_denied(context):
    client, app, engine, users, sample, device, other, headers, _ = context
    from tests.capture_support import seed_session

    session_id = seed_session(engine, sample, device_id=other, device_creator_id=other)
    event = _event(sample, device, "a" * 64)
    event["payload"]["session_id"] = str(session_id)
    event["payload_sha256"] = event_digest("capture_pair_upload", event["payload"])
    response = client.post("/v1/edge/sync", headers=headers, json=event)
    assert response.status_code == 403, response.text
    with engine.connect() as conn:
        assert conn.execute(select(func.count()).select_from(SyncInbox)).scalar_one() == 0


def test_concurrent_different_payloads_one_receipt_one_quarantine(context):
    client, app, engine, users, sample, device, _, headers, _ = context
    rgb = _image("RGB", (20, 60, 100))
    digest = hashlib.sha256(rgb).hexdigest()
    assert (
        client.put(
            f"/v1/edge/assets/{digest}?role=rgb",
            headers={**headers, "Content-Type": "image/png"},
            content=rgb,
        ).status_code
        == 201
    )
    first = _event(sample, device, digest)
    second = json.loads(json.dumps(first))
    second["payload"]["camera_telemetry"] = {"gain": 7}
    second["payload_sha256"] = event_digest("capture_pair_upload", second["payload"])

    def submit(body):
        return client.post("/v1/edge/sync", headers=headers, json=body)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(submit, [first, second]))
    assert sorted(r.status_code for r in results) == [201, 409], [r.text for r in results]
    with engine.connect() as conn:
        assert conn.execute(select(func.count()).select_from(SyncInbox)).scalar_one() == 1
        assert conn.execute(select(func.count()).select_from(SyncConflict)).scalar_one() == 1
        payload_hash = conn.execute(select(SyncConflict.received_payload_asset_sha256)).scalar_one()
    with app.state.blob_store.open_verified(payload_hash) as stream:
        quarantined = json.loads(stream.read())
    losing = second if results[1].status_code == 409 else first
    assert quarantined["camera_telemetry"] == losing["payload"]["camera_telemetry"]


def test_missing_blob_and_retired_device_are_denied(context):
    client, app, engine, users, sample, device, _, headers, service = context
    rgb = _image("RGB", (9, 19, 29))
    digest = hashlib.sha256(rgb).hexdigest()
    assert (
        client.put(
            f"/v1/edge/assets/{digest}?role=rgb",
            headers={**headers, "Content-Type": "image/png"},
            content=rgb,
        ).status_code
        == 201
    )
    for blob in app.state.blob_store._root.rglob(digest):
        blob.unlink()
    event = _event(sample, device, digest)
    missing = client.post("/v1/edge/sync", headers=headers, json=event)
    assert missing.status_code == 422, missing.text
    assert missing.json()["error"] == "asset_missing"
    with engine.connect() as conn:
        for model in (SyncInbox, ImagePair, CaptureSession):
            assert conn.execute(select(func.count()).select_from(model)).scalar_one() == 0
    service.retire(device, users["admin"])
    assert client.post("/v1/edge/sync", headers=headers, json=event).status_code == 401
    assert client.get("/v1/edge/samples", headers=headers).status_code == 401


def test_blob_probe_and_qc_run_outside_the_write_lock(context, monkeypatch):
    client, app, engine, users, sample, device, _, headers, _ = context
    rgb = _image("RGB", (10, 20, 30))
    digest = hashlib.sha256(rgb).hexdigest()
    client.put(
        f"/v1/edge/assets/{digest}?role=rgb",
        headers={**headers, "Content-Type": "image/png"},
        content=rgb,
    )
    from app.services.edge_sync import EdgeSyncService

    original = EdgeSyncService._prepare
    wrote: list[bool] = []

    def prepare_with_foreign_write(self, payload):
        # An unrelated writer must not be blocked while blobs are probed and QC runs.
        seed_sample(engine, users["admin"])
        wrote.append(True)
        return original(self, payload)

    monkeypatch.setattr(EdgeSyncService, "_prepare", prepare_with_foreign_write)
    response = client.post("/v1/edge/sync", headers=headers, json=_event(sample, device, digest))
    assert response.status_code == 201, response.text
    assert wrote == [True]


def test_fallback_prepare_leaves_the_write_transaction(context, monkeypatch):
    client, app, engine, users, sample, device, _, headers, _ = context
    rgb = _image("RGB", (11, 22, 33))
    digest = hashlib.sha256(rgb).hexdigest()
    client.put(
        f"/v1/edge/assets/{digest}?role=rgb",
        headers={**headers, "Content-Type": "image/png"},
        content=rgb,
    )
    from app.services.edge_sync import EdgeSyncService, SyncError

    real_check = EdgeSyncService._check_refs
    real_prepare = EdgeSyncService._prepare
    calls = {"check": 0, "prepare": 0}

    def check_fails_once(self, conn, principal, payload):
        calls["check"] += 1
        if calls["check"] == 1:  # pre-phase sees the reference as unavailable
            raise SyncError("missing_dependency", 422, "unavailable", {})
        return real_check(self, conn, principal, payload)

    def prepare_outside_transaction(self, payload):
        calls["prepare"] += 1
        seed_sample(engine, users["admin"])  # blocked if a write transaction were open
        return real_prepare(self, payload)

    monkeypatch.setattr(EdgeSyncService, "_check_refs", check_fails_once)
    monkeypatch.setattr(EdgeSyncService, "_prepare", prepare_outside_transaction)
    response = client.post("/v1/edge/sync", headers=headers, json=_event(sample, device, digest))
    assert response.status_code == 201, response.text
    assert calls["prepare"] == 1


def test_concurrent_syncs_with_realistic_images(context):
    import os

    client, app, engine, users, sample, device, _, headers, _ = context
    events = []
    for index in range(4):
        buffer = io.BytesIO()
        Image.frombytes("RGB", (1600, 1200), os.urandom(1600 * 1200 * 3)).save(buffer, format="PNG")
        data = buffer.getvalue()
        digest = hashlib.sha256(data).hexdigest()
        assert (
            client.put(
                f"/v1/edge/assets/{digest}?role=rgb",
                headers={**headers, "Content-Type": "image/png"},
                content=data,
            ).status_code
            == 201
        )
        event = _event(sample, device, digest)
        event["idempotency_key"] = f"key-{index}"
        events.append(event)

    def submit(event):
        return client.post("/v1/edge/sync", headers=headers, json=event)

    def foreign_write(_):
        seed_sample(engine, users["admin"])
        return 201

    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = [pool.submit(submit, e) for e in events]
        futures += [pool.submit(foreign_write, i) for i in range(2)]
        results = [f.result() for f in futures]
    codes = [r.status_code if hasattr(r, "status_code") else r for r in results]
    assert codes == [201] * 6, codes
