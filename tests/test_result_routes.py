"""Sealed result read routes on SQLite and local PostgreSQL."""

import hashlib
import io
import json
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.config import Settings
from app.domain.identity_contract import Principal
from app.main import create_app
from app.models.capture import Asset, CaptureSession, ImagePair
from app.models.identity import User
from app.models.results import AnalysisRun, KernelMeasurement, PredictedInstance, RunSeal
from app.security.dependencies import get_principal
from app.services.result_publisher import PublishPayload, build_publish
from tests.capture_support import NOW, seed_pair, seed_session
from tests.test_job_queue import enqueue
from tests.test_result_publisher import _payload
from tests.test_results_conformance import _variants

pytest_plugins = ("tests.test_job_queue",)

_CONTRACT = json.loads((Path(__file__).parent / "contracts/results-provisional.json").read_text())


def _setup(queue_env):
    enqueue(queue_env)
    engine, queue = queue_env[:2]
    claimed = queue.claim_next("worker")
    assert claimed is not None
    assert queue.complete(claimed, build_publish(_payload(claimed, queue_env)))
    app = create_app(
        Settings(
            _env_file=None,
            env="test",
            database_url=engine.url.render_as_string(hide_password=False),
        )
    )
    owner = Principal(queue_env[2].user_id, "evaluator", "Owner")
    app.dependency_overrides[get_principal] = lambda: owner
    return app, claimed, owner


def test_routes_history_pagination_manifest_and_authz(queue_env):
    app, claimed, owner = _setup(queue_env)
    run = str(claimed.run_id)
    with TestClient(app) as client:
        status = client.get(f"/v1/runs/{run}")
        assert status.status_code == 200 and status.json()["sealed"] is True
        history = client.get("/v1/runs", params={"limit": 1})
        assert history.status_code == 200 and history.json()["items"][0]["run_id"] == run
        full = client.get(f"/v1/runs/{run}/kernels", params={"limit": 1})
        summary = client.get(f"/v1/runs/{run}/kernels", params={"projection": "summary"})
        assert full.status_code == summary.status_code == 200
        assert "runtime_config" in full.json()["items"][0]
        assert "runtime_config" not in summary.json()["items"][0]
        assert client.get(f"/v1/runs/{run}/kernels", params={"after": 1}).json() == {
            "items": [],
            "next_after": None,
        }
        manifest = client.get(f"/v1/runs/{run}/manifest")
        assert manifest.status_code == 200
        data = manifest.json()
        assert data["inference_location"] == "host_api"
        assert data["config_sha256"] == data["artifact_sha256"] == "a" * 64
        assert data["assets"]["rgb"].startswith(f"/v1/runs/{run}/assets/")
        assert client.get(f"/v1/runs/{run}/assets/{'f' * 64}").status_code == 404
        app.dependency_overrides[get_principal] = lambda: Principal(uuid4(), "evaluator", "Other")
        assert client.get(f"/v1/runs/{run}").status_code == 403
        assert client.get(f"/v1/runs/{run}/manifest").status_code == 403
        assert client.get("/v1/runs").json()["items"] == []
        app.dependency_overrides[get_principal] = lambda: owner


def test_imported_run_readback_and_export(queue_env):
    if queue_env[0].dialect.name == "postgresql":
        pytest.skip("Imported-row readback requires a PostgreSQL fixture without downgrade")
    app, claimed, _ = _setup(queue_env)
    engine = queue_env[0]
    imported_id = uuid4()
    with engine.begin() as conn:
        server = (
            conn.execute(select(AnalysisRun.__table__).where(AnalysisRun.id == claimed.run_id))
            .mappings()
            .one()
        )
        seal = (
            conn.execute(select(RunSeal.__table__).where(RunSeal.run_id == claimed.run_id))
            .mappings()
            .one()
        )
        run_values = dict(server)
        run_values.update(
            id=imported_id,
            job_id=None,
            origin="edge_import",
            inference_location="local_edge_pi5",
        )
        conn.execute(AnalysisRun.__table__.insert().values(**run_values))
        seal_values = dict(seal)
        seal_values["run_id"] = imported_id
        conn.execute(RunSeal.__table__.insert().values(**seal_values))
    app.dependency_overrides[get_principal] = lambda: Principal(uuid4(), "researcher", "Staff")
    with TestClient(app) as client:
        status = client.get(f"/v1/runs/{imported_id}")
        assert status.status_code == 200, status.text
        assert status.json()["job_id"] is None
        assert status.json()["origin"] == "edge_import"
        assert status.json()["inference_location"] == "local_edge_pi5"
        history = client.get("/v1/runs")
        assert str(imported_id) in {item["run_id"] for item in history.json()["items"]}
        exported = client.get(f"/v1/runs/{imported_id}/export.json")
        assert exported.status_code == 200 and exported.content == seal["json_bytes"]
        app.dependency_overrides[get_principal] = lambda: Principal(uuid4(), "evaluator", "Other")
        assert client.get(f"/v1/runs/{imported_id}").status_code == 403


def test_sweep_read_only_and_exports_are_sealed_bytes(queue_env):
    app, claimed, _owner = _setup(queue_env)
    run = str(claimed.run_id)
    engine = queue_env[0]
    with engine.connect() as conn:
        counts_before = tuple(
            conn.execute(select(func.count()).select_from(table)).scalar_one()
            for table in (AnalysisRun, PredictedInstance, KernelMeasurement, RunSeal)
        )
        seal = conn.execute(
            select(
                RunSeal.json_bytes, RunSeal.json_sha256, RunSeal.csv_bytes, RunSeal.csv_sha256
            ).where(RunSeal.run_id == claimed.run_id)
        ).one()
        sealed = {"json": (seal[0], seal[1]), "csv": (seal[2], seal[3])}
    with TestClient(app) as client:
        sweep = client.get(f"/v1/runs/{run}/sweep")
        assert sweep.status_code == 200
        points = sweep.json()["points"]
        assert [point["threshold"] for point in points] == _CONTRACT["sweep_thresholds"]
        assert points[10]["chalky_count"] == 1
        assert points[11]["chalky_count"] == 0
        for format, (expected, digest) in sealed.items():
            first = client.get(f"/v1/runs/{run}/export.{format}")
            second = client.get(f"/v1/runs/{run}/export.{format}")
            assert first.status_code == second.status_code == 200
            assert first.content == second.content == expected
            assert hashlib.sha256(first.content).hexdigest() == digest
    with engine.connect() as conn:
        counts_after = tuple(
            conn.execute(select(func.count()).select_from(table)).scalar_one()
            for table in (AnalysisRun, PredictedInstance, KernelMeasurement, RunSeal)
        )
        hashes_after = conn.execute(
            select(RunSeal.json_sha256, RunSeal.csv_sha256).where(RunSeal.run_id == claimed.run_id)
        ).one()
    assert counts_before == counts_after
    assert tuple(hashes_after) == (sealed["json"][1], sealed["csv"][1])


def test_private_asset_link_and_stream_authorization(queue_env):
    payload = b"\x89PNG\r\n\x1a\nprivate-run-image"
    digest = hashlib.sha256(payload).hexdigest()
    engine = queue_env[0]
    with engine.begin() as conn:
        conn.execute(
            Asset.__table__.insert().values(
                sha256=digest,
                first_registered_role="rgb",
                media_type="image/png",
                byte_size=len(payload),
                width_px=1,
                height_px=1,
                storage_backend="local_fs",
                created_at=NOW,
                purged_at=None,
            )
        )
    with engine.connect() as conn:
        sample_id = conn.execute(
            select(CaptureSession.sample_id)
            .join(ImagePair, ImagePair.session_id == CaptureSession.id)
            .where(ImagePair.id == queue_env[3])
        ).scalar_one()
    capture_id = seed_session(engine, sample_id, user_id=queue_env[2].user_id)
    pair_id = seed_pair(engine, capture_id, rgb_sha256=digest, user_id=queue_env[2].user_id)
    env = (engine, queue_env[1], queue_env[2], pair_id, queue_env[4])
    app, claimed, owner = _setup(env)
    app.state.blob_store.put(io.BytesIO(payload), expected_sha256=digest)
    run = str(claimed.run_id)
    missing = "f" * 64
    with TestClient(app) as client:
        manifest = client.get(f"/v1/runs/{run}/manifest")
        assert manifest.status_code == 200
        link = manifest.json()["assets"]["rgb"]
        assert link == f"/v1/runs/{run}/assets/{digest}"
        response = client.get(link)
        assert response.status_code == 200 and response.content == payload

        app.dependency_overrides[get_principal] = lambda: Principal(uuid4(), "researcher", "Staff")
        assert client.get(f"/v1/runs/{run}/manifest").status_code == 200
        response = client.get(link)
        assert response.status_code == 200 and response.content == payload

        app.dependency_overrides[get_principal] = lambda: Principal(uuid4(), "evaluator", "Other")
        assert client.get(f"/v1/runs/{run}/manifest").status_code == 403
        assert client.get(link).status_code == 403
        assert client.get(f"/v1/runs/{run}/assets/{missing}").status_code == 403
        assert client.get(f"/v1/runs/{uuid4()}/assets/{digest}").status_code == 404

        app.dependency_overrides.pop(get_principal)
        assert client.get(f"/v1/runs/{run}/manifest").status_code == 401
        assert client.get(link).status_code == 401
        app.dependency_overrides[get_principal] = lambda: owner
        assert client.get(f"/v1/runs/{run}/assets/{missing}").status_code == 404


def test_history_cursor_has_no_duplicates_or_gaps(queue_env):
    app, claimed, owner = _setup(queue_env)
    additional = [enqueue(queue_env, key) for key in ("second", "third")]
    expected = {str(claimed.run_id), *(str(row.run_id) for row in additional)}
    with TestClient(app) as client:
        seen = []
        cursor = None
        while True:
            response = client.get(
                "/v1/runs", params={"limit": 1, **({"after": cursor} if cursor else {})}
            )
            assert response.status_code == 200
            page = response.json()
            seen.extend(item["run_id"] for item in page["items"])
            cursor = page["next_after"]
            if cursor is None:
                break
            assert len(seen) <= len(expected)
        assert len(seen) == len(expected)
        assert set(seen) == expected
        for invalid in ("not-a-cursor", "2026-12-11T00:00:00|not-a-uuid"):
            assert client.get("/v1/runs", params={"after": invalid}).status_code == 422
        app.dependency_overrides[get_principal] = lambda: Principal(uuid4(), "evaluator", "Other")
        assert client.get("/v1/runs", params={"after": cursor or "bad"}).status_code == 422
        assert client.get("/v1/runs").json()["items"] == []
        app.dependency_overrides[get_principal] = lambda: owner


def test_operator_session_scope_on_all_run_reads(queue_env):
    payload = b"operator-asset"
    digest = hashlib.sha256(payload).hexdigest()
    engine = queue_env[0]
    with engine.begin() as conn:
        conn.execute(
            Asset.__table__.insert().values(
                sha256=digest,
                first_registered_role="rgb",
                media_type="image/png",
                byte_size=len(payload),
                width_px=1,
                height_px=1,
                storage_backend="local_fs",
                created_at=NOW,
                purged_at=None,
            )
        )
        operator_id = conn.execute(
            select(User.id).where(User.role == "operator", User.is_active.is_(True))
        ).scalar_one()
    with engine.connect() as conn:
        sample_id = conn.execute(
            select(CaptureSession.sample_id)
            .join(ImagePair, ImagePair.session_id == CaptureSession.id)
            .where(ImagePair.id == queue_env[3])
        ).scalar_one()
    capture = seed_session(engine, sample_id, user_id=operator_id)
    pair = seed_pair(engine, capture, rgb_sha256=digest, user_id=operator_id)
    env = (engine, queue_env[1], queue_env[2], pair, queue_env[4])
    app, claimed, _ = _setup(env)
    app.state.blob_store.put(io.BytesIO(payload), expected_sha256=digest)
    run = str(claimed.run_id)
    asset = f"/v1/runs/{run}/assets/{digest}"
    paths = (
        f"/v1/runs/{run}",
        f"/v1/runs/{run}/kernels",
        f"/v1/runs/{run}/manifest",
        f"/v1/runs/{run}/export.json",
        asset,
    )
    with TestClient(app) as client:
        app.dependency_overrides[get_principal] = lambda: Principal(uuid4(), "operator", "Other")
        for path in paths:
            assert client.get(path).status_code == 403
        assert client.get("/v1/runs").json()["items"] == []
        app.dependency_overrides[get_principal] = lambda: Principal(operator_id, "operator", "Own")
        for path in paths:
            assert client.get(path).status_code == 200
        assert [item["run_id"] for item in client.get("/v1/runs").json()["items"]] == [run]


def test_kernels_three_page_walk(queue_env):
    enqueue(queue_env)
    engine, queue = queue_env[:2]
    claimed = queue.claim_next("worker")
    variants = _variants(claimed, queue_env)[:3]
    assert queue.complete(
        claimed, build_publish(PublishPayload(claimed.run_id, {"fixture": "provisional"}, variants))
    )
    app = create_app(
        Settings(
            _env_file=None,
            env="test",
            database_url=engine.url.render_as_string(hide_password=False),
        )
    )
    app.dependency_overrides[get_principal] = lambda: Principal(
        queue_env[2].user_id, "evaluator", "Owner"
    )
    seen = []
    after = None
    with TestClient(app) as client:
        while True:
            response = client.get(
                f"/v1/runs/{claimed.run_id}/kernels",
                params={"limit": 1, **({"after": after} if after is not None else {})},
            )
            assert response.status_code == 200
            page = response.json()
            seen.extend(item["kernel_index"] for item in page["items"])
            after = page["next_after"]
            if after is None:
                break
    assert seen == [1, 2, 3]


def test_dataset_replay_source_manifest_link_streams_octet_stream(queue_env):
    image = b"\x89PNG\r\n\x1a\nreplay-rgb"
    manifest_bytes = b'{"dataset":"replay","frames":[0]}\n'
    image_sha = hashlib.sha256(image).hexdigest()
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
    other = b"unrelated-octet-stream"
    other_sha = hashlib.sha256(other).hexdigest()
    engine = queue_env[0]
    rows = (
        (image_sha, "rgb", "image/png", image, 1),
        (manifest_sha, "source_manifest", "application/octet-stream", manifest_bytes, None),
        (other_sha, "source_manifest", "application/octet-stream", other, None),
    )
    with engine.begin() as conn:
        for sha, role, media_type, payload, size in rows:
            conn.execute(
                Asset.__table__.insert().values(
                    sha256=sha,
                    first_registered_role=role,
                    media_type=media_type,
                    byte_size=len(payload),
                    width_px=size,
                    height_px=size,
                    storage_backend="local_fs",
                    created_at=NOW,
                    purged_at=None,
                )
            )
    with engine.connect() as conn:
        sample_id = conn.execute(
            select(CaptureSession.sample_id)
            .join(ImagePair, ImagePair.session_id == CaptureSession.id)
            .where(ImagePair.id == queue_env[3])
        ).scalar_one()
    capture_id = seed_session(engine, sample_id, user_id=queue_env[2].user_id)
    pair_id = seed_pair(
        engine,
        capture_id,
        rgb_sha256=image_sha,
        source_manifest_sha256=manifest_sha,
        user_id=queue_env[2].user_id,
    )
    app, claimed, owner = _setup((engine, queue_env[1], queue_env[2], pair_id, queue_env[4]))
    for sha, _role, _media, payload, _size in rows:
        app.state.blob_store.put(io.BytesIO(payload), expected_sha256=sha)
    run = str(claimed.run_id)
    with TestClient(app) as client:
        assets = client.get(f"/v1/runs/{run}/manifest").json()["assets"]
        link = assets["source_manifest"]
        assert link == f"/v1/runs/{run}/assets/{manifest_sha}"
        response = client.get(link)
        assert response.status_code == 200
        assert response.content == manifest_bytes
        assert response.headers["content-type"] == "application/octet-stream"
        assert response.headers["cache-control"] == "private, no-store"
        assert response.headers["x-content-type-options"] == "nosniff"
        image_response = client.get(assets["rgb"])
        assert image_response.status_code == 200 and image_response.content == image
        assert image_response.headers["content-type"] == "image/png"
        # Non-image bytes not linked to this run's pair stay unreachable.
        assert client.get(f"/v1/runs/{run}/assets/{other_sha}").status_code == 404

        app.dependency_overrides[get_principal] = lambda: Principal(uuid4(), "evaluator", "Other")
        assert client.get(link).status_code == 403
        app.dependency_overrides[get_principal] = lambda: Principal(uuid4(), "operator", "Other")
        assert client.get(link).status_code == 403
        app.dependency_overrides.pop(get_principal)
        assert client.get(link).status_code == 401
