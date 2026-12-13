"""Run list filters and run metadata fields (sample_id, session_id, cultivar, model_arm)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from app.config import Settings
from app.domain.identity_contract import Principal
from app.main import create_app
from app.models.analysis import JobQueue, ModelArtifact
from app.models.capture import CaptureSession, Cultivar, ImagePair
from app.models.identity import User
from app.models.results import AnalysisRun
from app.security.dependencies import get_principal
from app.services.result_publisher import build_publish
from tests.capture_support import (
    NOW,
    seed_asset,
    seed_cultivar,
    seed_device,
    seed_pair,
    seed_sample,
    seed_session,
)
from tests.test_job_queue import enqueue
from tests.test_result_publisher import _payload

pytest_plugins = ("tests.test_job_queue",)


def _app_for(engine, principal: Principal):
    app = create_app(
        Settings(
            _env_file=None,
            env="test",
            database_url=engine.url.render_as_string(hide_password=False),
        )
    )
    app.dependency_overrides[get_principal] = lambda: principal
    return app


def test_run_list_filters_fields_and_cursor_paging(queue_env):
    engine, queue, requester, pair_a, artifact_a = queue_env
    with engine.connect() as conn:
        session_a = conn.execute(
            select(ImagePair.session_id).where(ImagePair.id == pair_a)
        ).scalar_one()
        sample_a = conn.execute(
            select(CaptureSession.sample_id).where(CaptureSession.id == session_a)
        ).scalar_one()
        cultivar_a = conn.execute(select(Cultivar.id)).scalar_one()

    # Second cultivar, pilot sample (no cultivar), device, session, pair, and B_nir artifact.
    cultivar_b = seed_cultivar(engine, nsic_code="NSIC Rc 160")
    sample_b = seed_sample(engine, requester.user_id, cultivar_id=cultivar_b, is_pilot=False)
    sample_pilot = seed_sample(engine, requester.user_id, cultivar_id=None, is_pilot=True)
    device_b = seed_device(engine, requester.user_id)
    session_b = seed_session(
        engine,
        sample_b,
        user_id=requester.user_id,
        device_id=device_b,
        capture_source="pi5_conveyor_v2",
    )
    session_pilot = seed_session(engine, sample_pilot, user_id=requester.user_id)
    sha_b = seed_asset(engine, "b" * 64)
    pair_b = seed_pair(engine, session_b, rgb_sha256=sha_b, user_id=requester.user_id)
    pair_pilot = seed_pair(engine, session_pilot, rgb_sha256=sha_b, user_id=requester.user_id)

    artifact_b = uuid4()
    with engine.begin() as conn:
        conn.execute(
            ModelArtifact.__table__.insert().values(
                id=artifact_b,
                family="yolo11n-seg",
                arm_code="B_nir",
                version_tag="v1-b",
                runtime_format="onnx",
                precision="fp32",
                sha256=sha_b,
                artifact_manifest_sha256=sha_b,
                artifact_identity_sha256="e" * 64,
                input_channels=3,
                input_size=640,
                class_map_json={},
                registered_by_user_id=requester.user_id,
                created_at=NOW,
            )
        )

    # Run 1: succeeded on sample_a / session_a / cultivar_a / A_rgb (no device)
    run_a = enqueue(queue_env, "run-a")
    claimed_a = queue.claim_next("worker-a")
    assert claimed_a is not None
    assert queue.complete(claimed_a, build_publish(_payload(claimed_a, queue_env)))

    # Run 2: failed on pilot sample (cultivar is None)
    run_pilot = enqueue((engine, queue, requester, pair_pilot, artifact_a), "run-pilot")
    claimed_pilot = queue.claim_next("worker-pilot")
    assert claimed_pilot is not None and claimed_pilot.run_id == run_pilot.run_id
    assert queue.fail(claimed_pilot, permanent=True, error="inference_failed")

    # Run 3: queued on sample_b / session_b / cultivar_b / device_b / B_nir
    run_b = enqueue((engine, queue, requester, pair_b, artifact_b), "run-b")

    t0 = datetime(2026, 12, 10, 12, 0, 0, tzinfo=UTC)
    t1 = t0 + timedelta(hours=1)
    t2 = t0 + timedelta(hours=2)
    with engine.connect() as conn:
        actual_times = {
            row[0]: row[1]
            for row in conn.execute(select(JobQueue.run_id, JobQueue.created_at)).all()
        }
    earliest = min(actual_times.values())
    latest = max(actual_times.values())

    app = _app_for(engine, Principal(requester.user_id, "researcher", "Staff"))
    with TestClient(app) as client:
        all_resp = client.get("/v1/runs")
        assert all_resp.status_code == 200, all_resp.text
        by_id = {item["run_id"]: item for item in all_resp.json()["items"]}
        assert set(by_id) == {str(run_a.run_id), str(run_b.run_id), str(run_pilot.run_id)}

        item_a = by_id[str(run_a.run_id)]
        assert item_a["sample_id"] == str(sample_a)
        assert item_a["session_id"] == str(session_a)
        assert item_a["model_arm"] == "A_rgb"
        assert item_a["cultivar"] == {
            "cultivar_id": str(cultivar_a),
            "nsic_code": "NSIC Rc 222",
            "common_name": None,
            "grain_type": None,
        }
        assert "estimated_pns_grade" not in item_a and "region" not in item_a

        item_b = by_id[str(run_b.run_id)]
        assert item_b["sample_id"] == str(sample_b)
        assert item_b["session_id"] == str(session_b)
        assert item_b["model_arm"] == "B_nir"
        assert item_b["cultivar"]["cultivar_id"] == str(cultivar_b)
        assert item_b["cultivar"]["nsic_code"] == "NSIC Rc 160"

        item_pilot = by_id[str(run_pilot.run_id)]
        assert item_pilot["sample_id"] == str(sample_pilot)
        assert item_pilot["session_id"] == str(session_pilot)
        assert item_pilot["cultivar"] is None
        assert item_pilot["model_arm"] == "A_rgb"

        # GET /v1/runs/{run_id} returns the same metadata fields.
        detail = client.get(f"/v1/runs/{run_b.run_id}")
        assert detail.status_code == 200
        assert detail.json()["sample_id"] == str(sample_b)
        assert detail.json()["session_id"] == str(session_b)
        assert detail.json()["model_arm"] == "B_nir"
        assert detail.json()["cultivar"]["nsic_code"] == "NSIC Rc 160"

        # Individual filters.
        assert [
            i["run_id"]
            for i in client.get("/v1/runs", params={"sample_id": str(sample_b)}).json()["items"]
        ] == [str(run_b.run_id)]
        assert [
            i["run_id"]
            for i in client.get("/v1/runs", params={"session_id": str(session_a)}).json()["items"]
        ] == [str(run_a.run_id)]
        assert [
            i["run_id"]
            for i in client.get("/v1/runs", params={"cultivar_id": str(cultivar_b)}).json()["items"]
        ] == [str(run_b.run_id)]
        assert [
            i["run_id"]
            for i in client.get("/v1/runs", params={"device_id": str(device_b)}).json()["items"]
        ] == [str(run_b.run_id)]
        assert [
            i["run_id"]
            for i in client.get("/v1/runs", params={"status": "succeeded"}).json()["items"]
        ] == [str(run_a.run_id)]
        assert [
            i["run_id"] for i in client.get("/v1/runs", params={"status": "queued"}).json()["items"]
        ] == [str(run_b.run_id)]
        assert [
            i["run_id"] for i in client.get("/v1/runs", params={"status": "failed"}).json()["items"]
        ] == [str(run_pilot.run_id)]

        # Date range filter (from / to).
        in_range = client.get(
            "/v1/runs",
            params={
                "from": earliest.isoformat(),
                "to": (latest + timedelta(seconds=1)).isoformat(),
            },
        )
        assert in_range.status_code == 200 and len(in_range.json()["items"]) == 3
        future = client.get(
            "/v1/runs",
            params={"from": (latest + timedelta(hours=1)).isoformat()},
        )
        assert future.status_code == 200 and future.json()["items"] == []
        past = client.get(
            "/v1/runs",
            params={"to": (earliest - timedelta(hours=1)).isoformat()},
        )
        assert past.status_code == 200 and past.json()["items"] == []

        # Validation errors: from > to, naive datetime, invalid status.
        assert (
            client.get(
                "/v1/runs", params={"from": t2.isoformat(), "to": t1.isoformat()}
            ).status_code
            == 422
        )
        assert client.get("/v1/runs", params={"from": "2026-12-10T12:00:00"}).status_code == 422
        assert client.get("/v1/runs", params={"status": "unknown"}).status_code == 422

        # Cursor paging with filter returns no duplicates or gaps.
        run_a2 = enqueue(queue_env, "run-a-2")
        seen = []
        cursor = None
        while True:
            resp = client.get(
                "/v1/runs",
                params={
                    "sample_id": str(sample_a),
                    "limit": 1,
                    **({"after": cursor} if cursor else {}),
                },
            )
            assert resp.status_code == 200
            page = resp.json()
            seen.extend(item["run_id"] for item in page["items"])
            cursor = page["next_after"]
            if cursor is None:
                break
        assert seen and set(seen) == {str(run_a.run_id), str(run_a2.run_id)}
        assert len(seen) == 2


def test_run_filters_enforce_operator_scope(queue_env):
    engine, queue, requester, pair_admin, artifact_id = queue_env
    with engine.connect() as conn:
        operator_id = conn.execute(
            select(User.id).where(User.role == "operator", User.is_active.is_(True))
        ).scalar_one()
        sample_id = conn.execute(
            select(CaptureSession.sample_id)
            .join(ImagePair, ImagePair.session_id == CaptureSession.id)
            .where(ImagePair.id == pair_admin)
        ).scalar_one()

    admin_run = enqueue(queue_env, "admin-scoped")
    op_session = seed_session(engine, sample_id, user_id=operator_id)
    op_pair = seed_pair(engine, op_session, user_id=operator_id)
    op_run = enqueue((engine, queue, requester, op_pair, artifact_id), "op-scoped")

    app = _app_for(engine, Principal(operator_id, "operator", "Own"))
    with TestClient(app) as client:
        # Filtering by sample_id still excludes admin's run on the same sample.
        resp = client.get("/v1/runs", params={"sample_id": str(sample_id), "status": "queued"})
        assert resp.status_code == 200
        assert [item["run_id"] for item in resp.json()["items"]] == [str(op_run.run_id)]

        # Unrelated operator gets empty list even with explicit filters.
        app.dependency_overrides[get_principal] = lambda: Principal(uuid4(), "operator", "Other")
        other_resp = client.get(
            "/v1/runs",
            params={"sample_id": str(sample_id), "session_id": str(op_session)},
        )
        assert other_resp.status_code == 200 and other_resp.json()["items"] == []

        # Evaluator stays forbidden.
        app.dependency_overrides[get_principal] = lambda: Principal(uuid4(), "evaluator", "Eval")
        assert client.get("/v1/runs", params={"sample_id": str(sample_id)}).status_code == 403
        assert admin_run.run_id != op_run.run_id


_FROM = datetime(2026, 12, 10, 12, 0, 0, tzinfo=UTC)
_TO = _FROM + timedelta(hours=2)
_MID = _FROM + timedelta(hours=1)


def _edge_run(engine, pair_id, artifact_id, created_at, run_id=None):
    run_id = run_id or uuid4()
    with engine.begin() as conn:
        conn.execute(
            AnalysisRun.__table__.insert().values(
                id=run_id,
                origin="edge_import",
                job_id=None,
                image_pair_id=pair_id,
                model_artifact_id=artifact_id,
                config_sha256="c" * 64,
                artifact_sha256="a" * 64,
                quantification_paradigm="paradigm_1_end_to_end",
                inference_location="local_edge_pi5",
                manifest_json={},
                created_at=created_at,
            )
        )
    return run_id


@pytest.fixture
def purge_edge_runs(queue_env):
    """Remove jobless edge rows so the PostgreSQL fixture can downgrade (disposable DB only)."""
    yield
    engine = queue_env[0]
    if engine.dialect.name == "postgresql":
        with engine.begin() as conn:
            conn.execute(text("SET LOCAL session_replication_role = replica"))
            conn.execute(text("DELETE FROM gv.analysis_runs WHERE origin = 'edge_import'"))


def _ids(resp):
    assert resp.status_code == 200, resp.text
    return {item["run_id"] for item in resp.json()["items"]}


def test_date_bounds_from_inclusive_to_exclusive_for_both_origins(queue_env, purge_edge_runs):
    engine, _, requester, pair_id, artifact_id = queue_env
    jobs = [enqueue(queue_env, f"bound-{i}") for i in range(2)]
    with engine.connect() as conn:
        job_times = {
            row[0]: row[1]
            for row in conn.execute(select(JobQueue.run_id, JobQueue.created_at)).all()
        }
    edge = {stamp: _edge_run(engine, pair_id, artifact_id, stamp) for stamp in (_FROM, _MID, _TO)}
    second = timedelta(seconds=1)

    app = _app_for(engine, Principal(requester.user_id, "researcher", "Staff"))
    with TestClient(app) as client:
        # server_worker: a run exactly at `from` is included, exactly at `to` is excluded.
        for job in jobs:
            at = job_times[job.run_id]
            inside = {"from": at.isoformat(), "to": (at + second).isoformat()}
            before = {"from": (at - second).isoformat(), "to": at.isoformat()}
            assert str(job.run_id) in _ids(client.get("/v1/runs", params=inside))
            assert str(job.run_id) not in _ids(client.get("/v1/runs", params=before))

        # edge_import: [FROM, TO) includes FROM and MID but not TO.
        got = _ids(
            client.get("/v1/runs", params={"from": _FROM.isoformat(), "to": _TO.isoformat()})
        )
        assert got == {str(edge[_FROM]), str(edge[_MID])}
        # Adjacent ranges partition the timeline: the run exactly at TO is in the next one only.
        later = _ids(
            client.get(
                "/v1/runs",
                params={"from": _TO.isoformat(), "to": (_TO + timedelta(hours=1)).isoformat()},
            )
        )
        assert str(edge[_TO]) in later and str(edge[_MID]) not in later
        # Equivalent offsets normalise to the same instant.
        plus8 = _TO.astimezone(timezone(timedelta(hours=8))).isoformat()
        assert _ids(client.get("/v1/runs", params={"from": _FROM.isoformat(), "to": plus8})) == got


def test_edge_import_filters_status_and_same_timestamp_cursor_tie(queue_env, purge_edge_runs):
    engine, _, requester, pair_id, artifact_id = queue_env
    with engine.connect() as conn:
        session_id = conn.execute(
            select(ImagePair.session_id).where(ImagePair.id == pair_id)
        ).scalar_one()
        sample_id = conn.execute(
            select(CaptureSession.sample_id).where(CaptureSession.id == session_id)
        ).scalar_one()
    tied = [_edge_run(engine, pair_id, artifact_id, _MID) for _ in range(3)]
    expected_order = [str(r) for r in sorted(tied, reverse=True)]

    app = _app_for(engine, Principal(requester.user_id, "researcher", "Staff"))
    with TestClient(app) as client:
        base = {"sample_id": str(sample_id), "session_id": str(session_id)}
        listed = client.get("/v1/runs", params=base).json()
        assert [i["run_id"] for i in listed["items"]] == expected_order
        assert {i["origin"] for i in listed["items"]} == {"edge_import"}
        assert {i["status"] for i in listed["items"]} == {"succeeded"}

        assert client.get("/v1/runs", params={**base, "status": "queued"}).json()["items"] == []
        assert _ids(client.get("/v1/runs", params={**base, "status": "succeeded"})) == set(
            expected_order
        )

        seen, cursor = [], None
        for _ in range(5):
            page = client.get(
                "/v1/runs", params={**base, "limit": 1, **({"after": cursor} if cursor else {})}
            ).json()
            seen.extend(i["run_id"] for i in page["items"])
            cursor = page["next_after"]
            if cursor is None:
                break
        assert seen == expected_order
