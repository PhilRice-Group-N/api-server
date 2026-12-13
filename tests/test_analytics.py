"""Analytics summaries: time buckets, group breakdowns, 0.05 r_chalk histogram, and scoping."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.config import Settings
from app.core_adapter.grainvision_results import sample_summary, validate_record
from app.domain.identity_contract import Principal
from app.main import create_app
from app.models.analysis import ModelArtifact
from app.models.capture import CaptureSession, Cultivar, ImagePair
from app.models.identity import User
from app.models.results import AnalysisRun
from app.security.dependencies import get_principal
from app.services.analytics import _bucket_start
from app.services.result_publisher import PublishPayload, build_publish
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


def _kernel_with_r(
    base: dict, run_id, idx: int, *, grain_px: int, chalky_px: int, validity: str = "valid"
):
    rec = dict(base)
    rec["run_id"] = str(run_id)
    rec["kernel_id"] = f"{run_id}:k{idx}"
    rec["kernel_index"] = idx
    rec["measurement_validity"] = validity
    if validity == "valid":
        ratio = round(chalky_px / grain_px, 6)
        rec["is_eligible_for_chalkiness"] = True
        rec["grain_class"] = "milled_grain"
        rec["invalid_reason"] = None
        rec["grain_pixels"] = grain_px
        rec["chalky_pixels"] = chalky_px
        rec["r_chalk"] = ratio
        rec["is_chalky_at_050"] = chalky_px * 2 >= grain_px
        rec["is_exact_zero"] = chalky_px == 0
        rec["is_borderline_040_060"] = 0.40 <= ratio <= 0.60
        rec["chalky_component_count"] = 0 if chalky_px == 0 else 1
        rec["exploratory_severity_band"] = (
            "trace_or_clear"
            if ratio < 0.25
            else "moderate"
            if ratio < 0.50
            else "high"
            if ratio < 0.75
            else "severe"
        )
    else:
        rec["is_eligible_for_chalkiness"] = False if validity == "excluded_class" else True
        rec["grain_class"] = "paddy_admixture" if validity == "excluded_class" else "milled_grain"
        rec["invalid_reason"] = validity
        rec["grain_pixels"] = None
        rec["chalky_pixels"] = None
        rec["r_chalk"] = None
        rec["is_chalky_at_050"] = None
        rec["is_exact_zero"] = None
        rec["is_borderline_040_060"] = None
        rec["exploratory_severity_band"] = None
        rec["chalky_component_count"] = None
        rec["clipped_chalk_rle"] = None
    return rec


def test_bucket_start_truncation_utc():
    dt = datetime(2026, 12, 16, 15, 42, 19, 123456, tzinfo=UTC)  # Wednesday
    assert _bucket_start(dt, "hour") == datetime(2026, 12, 16, 15, 0, 0, tzinfo=UTC)
    assert _bucket_start(dt, "day") == datetime(2026, 12, 16, 0, 0, 0, tzinfo=UTC)
    assert _bucket_start(dt, "week") == datetime(2026, 12, 14, 0, 0, 0, tzinfo=UTC)  # Monday
    assert _bucket_start(dt, "month") == datetime(2026, 12, 1, 0, 0, 0, tzinfo=UTC)


def test_analytics_summary_buckets_groups_histogram_and_paging(queue_env):
    engine, queue, requester, pair_a, _artifact_a = queue_env
    with engine.connect() as conn:
        cultivar_a = conn.execute(select(Cultivar.id)).scalar_one()
        sample_a = conn.execute(
            select(CaptureSession.sample_id)
            .join(ImagePair, ImagePair.session_id == CaptureSession.id)
            .where(ImagePair.id == pair_a)
        ).scalar_one()

    cultivar_b = seed_cultivar(engine, nsic_code="NSIC Rc 160")
    sample_b = seed_sample(engine, requester.user_id, cultivar_id=cultivar_b, is_pilot=False)
    device_b = seed_device(engine, requester.user_id)
    session_b = seed_session(
        engine,
        sample_b,
        user_id=requester.user_id,
        device_id=device_b,
        capture_source="pi5_conveyor_v2",
    )
    sha_b = seed_asset(engine, "b" * 64)
    pair_b = seed_pair(engine, session_b, rgb_sha256=sha_b, user_id=requester.user_id)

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

    # Run 1 on cultivar_a / A_rgb with boundary r_chalk values (0.0, 0.05, 0.50, 1.0) + excluded.
    enqueue(queue_env, "an-1")
    claimed_1 = queue.claim_next("w1")
    assert claimed_1 is not None
    base_1 = _payload(claimed_1, queue_env).kernels[0]
    kernels_1 = [
        _kernel_with_r(base_1, claimed_1.run_id, 1, grain_px=100, chalky_px=0),  # 0.00 -> bin 0
        _kernel_with_r(base_1, claimed_1.run_id, 2, grain_px=100, chalky_px=5),  # 0.05 -> bin 1
        _kernel_with_r(base_1, claimed_1.run_id, 3, grain_px=100, chalky_px=50),  # 0.50 -> bin 10
        _kernel_with_r(base_1, claimed_1.run_id, 4, grain_px=100, chalky_px=100),  # 1.00 -> bin 19
        _kernel_with_r(
            base_1, claimed_1.run_id, 5, grain_px=100, chalky_px=0, validity="excluded_class"
        ),
    ]
    assert queue.complete(
        claimed_1, build_publish(PublishPayload(claimed_1.run_id, {"f": 1}, kernels_1))
    )
    core_1 = sample_summary([validate_record(k) for k in kernels_1])

    # Run 2 on cultivar_b / device_b / B_nir with 2 valid kernels (0.20, 0.80).
    env_b = (engine, queue, requester, pair_b, artifact_b)
    enqueue(env_b, "an-2")
    claimed_2 = queue.claim_next("w2")
    assert claimed_2 is not None
    base_2 = {
        **_payload(claimed_2, env_b).kernels[0],
        "model_arm": "B_nir",
        "model_artifact_sha256": sha_b,
    }
    kernels_2 = [
        _kernel_with_r(base_2, claimed_2.run_id, 1, grain_px=100, chalky_px=20),  # 0.20 -> bin 4
        _kernel_with_r(base_2, claimed_2.run_id, 2, grain_px=100, chalky_px=80),  # 0.80 -> bin 16
    ]
    assert queue.complete(
        claimed_2, build_publish(PublishPayload(claimed_2.run_id, {"f": 2}, kernels_2))
    )
    core_2 = sample_summary([validate_record(k) for k in kernels_2])

    # Unsealed queued run must NOT affect analytics.
    enqueue(queue_env, "an-unsealed")

    app = _app_for(engine, Principal(requester.user_id, "researcher", "Staff"))
    with TestClient(app) as client:
        for bucket in ("hour", "day", "week", "month"):
            resp = client.get("/v1/analytics/summary", params={"bucket": bucket})
            assert resp.status_code == 200, resp.text
            body = resp.json()
            assert body["bucket"] == bucket
            assert body["run_count"] == 2
            assert body["detected_count"] == 7
            assert body["eligible_valid_kernel_count"] == 6
            assert body["excluded_kernel_count"] == 1
            assert body["chalky_kernel_count"] == 3
            assert body["count_chalky_pct"] == 50.0
            assert body["mean_r_chalk"] == round((0.0 + 0.05 + 0.50 + 1.0 + 0.20 + 0.80) / 6, 6)
            assert len(body["series"]) == 2
            assert "estimated_pns_grade" not in body and "region" not in body

            # Histogram has 20 fixed 0.05 bins with exact boundary placement.
            hist = body["r_chalk_histogram"]
            assert len(hist) == 20
            assert hist[0] == {"bin_start": 0.0, "bin_end": 0.05, "count": 1}
            assert hist[1] == {"bin_start": 0.05, "bin_end": 0.1, "count": 1}
            assert hist[4] == {"bin_start": 0.2, "bin_end": 0.25, "count": 1}
            assert hist[10] == {"bin_start": 0.5, "bin_end": 0.55, "count": 1}
            assert hist[16] == {"bin_start": 0.8, "bin_end": 0.85, "count": 1}
            assert hist[19] == {"bin_start": 0.95, "bin_end": 1.0, "count": 1}
            assert sum(b["count"] for b in hist) == 6

            # Group breakdowns match core compute_sample_summary for single-run groups.
            by_arm = {g["group_key"]: g for g in body["by_model_arm"]}
            assert by_arm["A_rgb"]["count_chalky_pct"] == core_1.count_chalky_pct
            assert by_arm["A_rgb"]["mean_r_chalk"] == core_1.mean_r_chalk
            assert by_arm["B_nir"]["count_chalky_pct"] == core_2.count_chalky_pct
            assert by_arm["B_nir"]["mean_r_chalk"] == core_2.mean_r_chalk

            by_cult = {g["group_key"]: g for g in body["by_cultivar"]}
            assert by_cult[str(cultivar_a)]["group_label"] == "NSIC Rc 222"
            assert by_cult[str(cultivar_b)]["group_label"] == "NSIC Rc 160"

            by_dev = {g["group_key"]: g for g in body["by_device"]}
            assert by_dev[str(device_b)]["run_count"] == 1
            assert by_dev[None]["run_count"] == 1

        # Cursor paging across series items.
        seen_arms = []
        cursor = None
        while True:
            page_resp = client.get(
                "/v1/analytics/summary",
                params={"bucket": "day", "limit": 1, **({"after": cursor} if cursor else {})},
            )
            assert page_resp.status_code == 200
            page = page_resp.json()
            seen_arms.extend(item["model_arm"] for item in page["series"])
            cursor = page["next_after"]
            if cursor is None:
                break
        assert set(seen_arms) == {"A_rgb", "B_nir"} and len(seen_arms) == 2

        # Filter by cultivar_id, device_id, model_arm, sample_id, and date range.
        filtered = client.get(
            "/v1/analytics/summary",
            params={
                "cultivar_id": str(cultivar_b),
                "device_id": str(device_b),
                "model_arm": "B_nir",
            },
        )
        assert filtered.status_code == 200 and filtered.json()["run_count"] == 1
        assert filtered.json()["count_chalky_pct"] == core_2.count_chalky_pct

        by_sample = client.get("/v1/analytics/summary", params={"sample_id": str(sample_a)})
        assert by_sample.status_code == 200 and by_sample.json()["run_count"] == 1

        future = client.get(
            "/v1/analytics/summary",
            params={"from": (datetime.now(UTC) + timedelta(days=1)).isoformat()},
        )
        assert future.status_code == 200
        assert future.json()["run_count"] == 0
        assert future.json()["count_chalky_pct"] is None
        assert future.json()["mean_r_chalk"] is None
        assert len(future.json()["r_chalk_histogram"]) == 20
        assert sum(b["count"] for b in future.json()["r_chalk_histogram"]) == 0

        # Validation errors.
        t1 = datetime(2026, 12, 10, 10, 0, tzinfo=UTC)
        t2 = t1 + timedelta(hours=1)
        assert (
            client.get(
                "/v1/analytics/summary", params={"from": t2.isoformat(), "to": t1.isoformat()}
            ).status_code
            == 422
        )
        assert client.get("/v1/analytics/summary", params={"bucket": "year"}).status_code == 422
        assert (
            client.get("/v1/analytics/summary", params={"after": "bad-cursor"}).status_code == 422
        )


def test_analytics_enforces_operator_scope_and_roles(queue_env):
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

    enqueue(queue_env, "admin-an")
    claimed_admin = queue.claim_next("w-admin")
    assert claimed_admin is not None
    assert queue.complete(claimed_admin, build_publish(_payload(claimed_admin, queue_env)))

    op_session = seed_session(engine, sample_id, user_id=operator_id)
    op_pair = seed_pair(engine, op_session, user_id=operator_id)
    op_env = (engine, queue, requester, op_pair, artifact_id)
    enqueue(op_env, "op-an")
    claimed_op = queue.claim_next("w-op")
    assert claimed_op is not None
    assert queue.complete(claimed_op, build_publish(_payload(claimed_op, op_env)))

    app = _app_for(engine, Principal(requester.user_id, "admin", "Admin"))
    with TestClient(app) as client:
        assert client.get("/v1/analytics/summary").json()["run_count"] == 2

        # Owner operator only sees their accessible run.
        app.dependency_overrides[get_principal] = lambda: Principal(operator_id, "operator", "Own")
        assert client.get("/v1/analytics/summary").json()["run_count"] == 1

        # Other operator sees zero runs.
        app.dependency_overrides[get_principal] = lambda: Principal(uuid4(), "operator", "Other")
        assert client.get("/v1/analytics/summary").json()["run_count"] == 0

        # Evaluator gets 403; unauthenticated gets 401.
        app.dependency_overrides[get_principal] = lambda: Principal(uuid4(), "evaluator", "Eval")
        assert client.get("/v1/analytics/summary").status_code == 403

        app.dependency_overrides.pop(get_principal)
        assert client.get("/v1/analytics/summary").status_code == 401


def _publish_run(env, key, chalky_pxs, *, validity="valid"):
    queue = env[1]
    enqueue(env, key)
    claimed = queue.claim_next(f"w-{key}")
    assert claimed is not None
    base = _payload(claimed, env).kernels[0]
    kernels = [
        _kernel_with_r(base, claimed.run_id, i + 1, grain_px=100, chalky_px=px, validity=validity)
        for i, px in enumerate(chalky_pxs)
    ]
    assert queue.complete(
        claimed, build_publish(PublishPayload(claimed.run_id, {"f": key}, kernels))
    )


def test_breakdowns_and_histogram_are_invariant_to_limit_and_batching(queue_env, monkeypatch):
    engine, _, requester, _, _ = queue_env
    # 21 ratios 0.00..1.00 in steps of 0.05 split over three runs hit every histogram bin,
    # including every internal boundary; a fourth sealed run has no valid kernels.
    for i in range(3):
        _publish_run(queue_env, f"inv-{i}", [5 * k for k in range(21) if k % 3 == i])
    _publish_run(queue_env, "inv-zero-valid", [0, 0], validity="excluded_class")

    app = _app_for(engine, Principal(requester.user_id, "researcher", "Staff"))

    def fetch(limit):
        with TestClient(app) as client:
            resp = client.get("/v1/analytics/summary", params={"bucket": "day", "limit": limit})
            assert resp.status_code == 200, resp.text
            return resp.json()

    small, large = fetch(1), fetch(100)
    for key in ("by_cultivar", "by_device", "by_model_arm", "r_chalk_histogram"):
        assert small[key] == large[key], key
    for key in (
        "run_count",
        "detected_count",
        "eligible_valid_kernel_count",
        "chalky_kernel_count",
    ):
        assert small[key] == large[key], key
    assert large["run_count"] == 4
    assert large["eligible_valid_kernel_count"] == 21
    counts = [b["count"] for b in large["r_chalk_histogram"]]
    assert counts == [1] * 19 + [2]
    assert large["excluded_kernel_count"] == 2

    # Tiny run batches must not change any result either.
    monkeypatch.setattr("app.services.analytics._RUN_BATCH", 1)
    assert fetch(100) == large


def test_analytics_date_bounds_from_inclusive_to_exclusive(queue_env):
    engine, _, requester, _, _ = queue_env
    _publish_run(queue_env, "bound-run", [10, 20])
    with engine.connect() as conn:
        at = conn.execute(select(AnalysisRun.created_at)).scalar_one()
    second = timedelta(seconds=1)

    app = _app_for(engine, Principal(requester.user_id, "researcher", "Staff"))
    with TestClient(app) as client:

        def run_count(**params):
            resp = client.get("/v1/analytics/summary", params=params)
            assert resp.status_code == 200, resp.text
            return resp.json()["run_count"]

        # A run exactly at `from` is included; exactly at `to` is excluded.
        assert run_count(**{"from": at.isoformat(), "to": (at + second).isoformat()}) == 1
        assert run_count(**{"from": (at - second).isoformat(), "to": at.isoformat()}) == 0
