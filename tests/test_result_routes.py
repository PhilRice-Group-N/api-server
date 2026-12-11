"""Sealed result read routes on SQLite and local PostgreSQL."""

import hashlib
import json
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.config import Settings
from app.domain.identity_contract import Principal
from app.main import create_app
from app.models.results import AnalysisRun, KernelMeasurement, PredictedInstance, RunSeal
from app.security.dependencies import get_principal
from app.services.result_publisher import build_publish
from tests.test_job_queue import enqueue
from tests.test_result_publisher import _payload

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
