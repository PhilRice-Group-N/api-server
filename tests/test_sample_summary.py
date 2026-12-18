"""Sample and run chalkiness summary routes using grainvision_core compute_sample_summary."""

from __future__ import annotations

from dataclasses import replace
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.config import Settings
from app.core_adapter.grainvision_results import sample_summary, validate_record
from app.domain.identity_contract import Principal
from app.main import create_app
from app.models.analysis import ModelArtifact
from app.models.capture import CaptureSession, ImagePair
from app.models.identity import User
from app.security.dependencies import get_principal
from app.services.result_publisher import PublishPayload, build_publish
from tests.capture_support import NOW, seed_asset, seed_pair, seed_sample, seed_session
from tests.test_job_queue import enqueue
from tests.test_result_publisher import _payload
from tests.test_results_conformance import _variants

pytest_plugins = ("tests.test_job_queue",)


def _complete_run(env, key: str, variants=None, **enqueue_kwargs):
    enqueued = enqueue(env, key, **enqueue_kwargs)
    queue = env[1]
    claimed = queue.claim_next(f"worker-{key}")
    assert claimed is not None and claimed.run_id == enqueued.run_id
    if variants is None:
        payload = _payload(claimed, env)
    else:
        payload = PublishPayload(claimed.run_id, {"fixture": "provisional"}, variants(claimed, env))
    assert queue.complete(claimed, build_publish(payload))
    return claimed, payload


def _app_for(engine, principal: Principal):
    admin_uid = (
        (principal.auth_user_id or principal.user_id) if principal.role == "admin" else None
    )
    resolved = (
        Principal(principal.user_id, principal.role, principal.display_name, auth_user_id=admin_uid)
        if principal.role == "admin" and principal.auth_user_id is None
        else principal
    )
    app = create_app(
        Settings(
            _env_file=None,
            env="test",
            database_url=engine.url.render_as_string(hide_password=False),
            sole_admin_auth_user_id=admin_uid,
        )
    )
    app.dependency_overrides[get_principal] = lambda: resolved
    return app


def test_run_and_sample_summary_match_core_compute_sample_summary(queue_env):
    engine, _, requester, pair_id, _ = queue_env
    claimed, payload = _complete_run(queue_env, "mixed", variants=_variants)
    expected = sample_summary([validate_record(rec) for rec in payload.kernels]).model_dump(
        mode="json"
    )
    with engine.connect() as conn:
        sample_id = conn.execute(
            select(CaptureSession.sample_id)
            .join(ImagePair, ImagePair.session_id == CaptureSession.id)
            .where(ImagePair.id == pair_id)
        ).scalar_one()
        session_id = conn.execute(
            select(ImagePair.session_id).where(ImagePair.id == pair_id)
        ).scalar_one()

    staff = Principal(requester.user_id, "researcher", "Staff")
    app = _app_for(engine, staff)
    with TestClient(app) as client:
        run_resp = client.get(f"/v1/runs/{claimed.run_id}/summary")
        assert run_resp.status_code == 200, run_resp.text
        run_body = run_resp.json()
        assert run_body["run_id"] == str(claimed.run_id)
        assert run_body["sample_id"] == str(sample_id)
        assert run_body["session_id"] == str(session_id)
        assert run_body["image_pair_id"] == str(pair_id)
        assert run_body["model_arm"] == "A_rgb"
        assert run_body["quantification_paradigm"] == "paradigm_1_end_to_end"
        assert "unmatched_kernel_count" not in run_body
        for key, value in expected.items():
            if key != "unmatched_kernel_count":
                assert run_body[key] == value
        assert "estimated_pns_grade" not in run_body
        assert "region" not in run_body

        sample_resp = client.get(f"/v1/samples/{sample_id}/summary")
        assert sample_resp.status_code == 200, sample_resp.text
        sample_body = sample_resp.json()
        assert sample_body["sample_id"] == str(sample_id)
        assert sample_body["latest_run_summary"] == run_body
        assert sample_body["items"] == [run_body]
        assert sample_body["next_after"] is None
        assert "estimated_pns_grade" not in sample_body
        assert "region" not in sample_body

        # Unsealed run returns 404 on /summary and is omitted from sample summary.
        queued = enqueue(queue_env, "unsealed")
        assert client.get(f"/v1/runs/{queued.run_id}/summary").status_code == 404
        assert len(client.get(f"/v1/samples/{sample_id}/summary").json()["items"]) == 1

        # Unknown sample returns 404; empty sample returns empty list and null latest.
        assert client.get(f"/v1/samples/{uuid4()}/summary").status_code == 404
        empty_sample = seed_sample(engine, requester.user_id)
        empty = client.get(f"/v1/samples/{empty_sample}/summary")
        assert empty.status_code == 200
        assert empty.json() == {
            "sample_id": str(empty_sample),
            "latest_run_summary": None,
            "items": [],
            "next_after": None,
        }


def test_sample_summary_operator_scope_and_roles(queue_env):
    engine, queue, requester, pair_id, artifact_id = queue_env
    with engine.connect() as conn:
        operator_id = conn.execute(
            select(User.id).where(User.role == "operator", User.is_active.is_(True))
        ).scalar_one()
        sample_id = conn.execute(
            select(CaptureSession.sample_id)
            .join(ImagePair, ImagePair.session_id == CaptureSession.id)
            .where(ImagePair.id == pair_id)
        ).scalar_one()

    # Admin run on admin session (operator must NOT see this).
    admin_run, _ = _complete_run(queue_env, "admin-run")

    # Run on operator's own session (operator MUST see this, other operator must NOT).
    op_session = seed_session(engine, sample_id, user_id=operator_id)
    op_pair = seed_pair(engine, op_session, user_id=operator_id)
    op_env = (engine, queue, requester, op_pair, artifact_id)
    op_run, _ = _complete_run(op_env, "op-run")

    app = _app_for(engine, Principal(requester.user_id, "admin", "Admin"))
    with TestClient(app) as client:
        # Admin sees both runs.
        admin_items = client.get(f"/v1/samples/{sample_id}/summary").json()["items"]
        assert {item["run_id"] for item in admin_items} == {
            str(admin_run.run_id),
            str(op_run.run_id),
        }

        # Owner operator sees only their accessible session's run.
        app.dependency_overrides[get_principal] = lambda: Principal(operator_id, "operator", "Own")
        op_body = client.get(f"/v1/samples/{sample_id}/summary").json()
        assert [item["run_id"] for item in op_body["items"]] == [str(op_run.run_id)]
        assert op_body["latest_run_summary"]["run_id"] == str(op_run.run_id)
        assert client.get(f"/v1/runs/{op_run.run_id}/summary").status_code == 200
        assert client.get(f"/v1/runs/{admin_run.run_id}/summary").status_code == 403
        assert (
            client.get(
                f"/v1/samples/{sample_id}/summary", params={"run_id": str(admin_run.run_id)}
            ).status_code
            == 403
        )

        # Unrelated operator sees zero runs and gets 403 on run summary.
        app.dependency_overrides[get_principal] = lambda: Principal(uuid4(), "operator", "Other")
        other_body = client.get(f"/v1/samples/{sample_id}/summary").json()
        assert other_body["items"] == [] and other_body["latest_run_summary"] is None
        assert client.get(f"/v1/runs/{op_run.run_id}/summary").status_code == 403

        # Evaluator is forbidden on both routes.
        app.dependency_overrides[get_principal] = lambda: Principal(uuid4(), "evaluator", "Eval")
        assert client.get(f"/v1/samples/{sample_id}/summary").status_code == 403
        assert client.get(f"/v1/runs/{op_run.run_id}/summary").status_code == 403

        # Unauthenticated gets 401.
        app.dependency_overrides.pop(get_principal)
        assert client.get(f"/v1/samples/{sample_id}/summary").status_code == 401
        assert client.get(f"/v1/runs/{op_run.run_id}/summary").status_code == 401


def test_sample_summary_cursor_paging_and_filters(queue_env):
    engine, queue, requester, pair_id, _ = queue_env
    with engine.connect() as conn:
        sample_id = conn.execute(
            select(CaptureSession.sample_id)
            .join(ImagePair, ImagePair.session_id == CaptureSession.id)
            .where(ImagePair.id == pair_id)
        ).scalar_one()

    nir_sha = seed_asset(engine, "b" * 64)
    nir_artifact_id = uuid4()
    with engine.begin() as conn:
        conn.execute(
            ModelArtifact.__table__.insert().values(
                id=nir_artifact_id,
                family="yolo11n-seg",
                arm_code="B_nir",
                version_tag="v1-nir",
                runtime_format="onnx",
                precision="fp32",
                sha256=nir_sha,
                artifact_manifest_sha256=nir_sha,
                artifact_identity_sha256="e" * 64,
                input_channels=3,
                input_size=640,
                class_map_json={},
                registered_by_user_id=requester.user_id,
                created_at=NOW,
            )
        )

    run1, _ = _complete_run(queue_env, "p1")
    run2, _ = _complete_run(queue_env, "p2")

    # Complete a third run using B_nir arm.
    b_env = (engine, queue, requester, pair_id, nir_artifact_id)
    enqueued_b = enqueue(b_env, "p3-b")
    claimed_b = queue.claim_next("worker-b")
    assert claimed_b is not None and claimed_b.run_id == enqueued_b.run_id
    base = _payload(claimed_b, b_env)
    b_kernel = {
        **base.kernels[0],
        "model_arm": "B_nir",
        "model_artifact_sha256": nir_sha,
    }
    assert queue.complete(claimed_b, build_publish(replace(base, kernels=(b_kernel,))))

    other_sample = seed_sample(engine, requester.user_id)
    app = _app_for(engine, Principal(requester.user_id, "researcher", "Staff"))
    with TestClient(app) as client:
        seen = []
        cursor = None
        latest_id = None
        while True:
            resp = client.get(
                f"/v1/samples/{sample_id}/summary",
                params={"limit": 1, **({"after": cursor} if cursor else {})},
            )
            assert resp.status_code == 200, resp.text
            page = resp.json()
            if latest_id is None:
                latest_id = page["latest_run_summary"]["run_id"]
            else:
                assert page["latest_run_summary"]["run_id"] == latest_id
            seen.extend(item["run_id"] for item in page["items"])
            cursor = page["next_after"]
            if cursor is None:
                break
            assert len(seen) <= 3
        assert len(seen) == 3
        assert set(seen) == {str(run1.run_id), str(run2.run_id), str(claimed_b.run_id)}

        # Filter by model_arm.
        only_b = client.get(f"/v1/samples/{sample_id}/summary", params={"model_arm": "B_nir"})
        assert only_b.status_code == 200
        assert [item["run_id"] for item in only_b.json()["items"]] == [str(claimed_b.run_id)]

        # Filter by run_id belonging to another sample returns 404.
        assert (
            client.get(
                f"/v1/samples/{other_sample}/summary", params={"run_id": str(run1.run_id)}
            ).status_code
            == 404
        )

        # Invalid cursor returns 422.
        assert (
            client.get(f"/v1/samples/{sample_id}/summary", params={"after": "bad"}).status_code
            == 422
        )


def _payload_with(env, claimed, kernels):
    return build_publish(replace(_payload(claimed, env), kernels=tuple(kernels)))


def _sealed_run(env, key, mutate):
    enqueued = enqueue(env, key)
    claimed = env[1].claim_next(f"worker-{key}")
    assert claimed is not None and claimed.run_id == enqueued.run_id
    assert env[1].complete(claimed, _payload_with(env, claimed, mutate(claimed, env)))
    return claimed


def _sample_of(engine, pair_id):
    with engine.connect() as conn:
        return conn.execute(
            select(CaptureSession.sample_id)
            .join(ImagePair, ImagePair.session_id == CaptureSession.id)
            .where(ImagePair.id == pair_id)
        ).scalar_one()


def test_summary_boundary_zero_valid_and_empty_runs(queue_env):
    engine, _, requester, pair_id, _ = queue_env
    sample_id = _sample_of(engine, pair_id)

    def boundary_only(claimed, env):
        return [_variants(claimed, env)[0]]

    def zero_valid(claimed, env):
        return _variants(claimed, env)[2:]

    boundary = _sealed_run(queue_env, "edge-boundary", boundary_only)
    no_valid = _sealed_run(queue_env, "edge-no-valid", zero_valid)
    empty = _sealed_run(queue_env, "edge-empty", lambda *_: [])

    app = _app_for(engine, Principal(requester.user_id, "researcher", "Staff"))
    with TestClient(app) as client:
        body = client.get(f"/v1/runs/{boundary.run_id}/summary").json()
        assert body["chalky_kernel_count"] == 1 and body["count_chalky_pct"] == 100.0
        assert body["mean_r_chalk"] == 0.5

        body = client.get(f"/v1/runs/{no_valid.run_id}/summary").json()
        assert body["eligible_valid_kernel_count"] == 0
        assert body["excluded_kernel_count"] == 1 and body["invalid_kernel_count"] == 1
        for key in ("chalky_kernel_count", "count_chalky_pct", "mean_r_chalk"):
            assert body[key] is None
        assert body["area_weighted_chalky_pct"] is None

        body = client.get(f"/v1/runs/{empty.run_id}/summary").json()
        assert body["detected_count"] == 0 and body["count_chalky_pct"] is None
        assert "unmatched_kernel_count" not in body

        both = client.get(
            f"/v1/samples/{sample_id}/summary",
            params={"model_arm": "A_rgb", "run_id": str(empty.run_id)},
        ).json()
        assert [i["run_id"] for i in both["items"]] == [str(empty.run_id)]
        none = client.get(
            f"/v1/samples/{sample_id}/summary",
            params={"model_arm": "B_nir", "run_id": str(empty.run_id)},
        ).json()
        assert none["items"] == [] and none["latest_run_summary"] is None
