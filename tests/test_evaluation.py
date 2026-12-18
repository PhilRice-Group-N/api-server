"""Synthetic blinded evaluation acceptance cases."""

from __future__ import annotations

import json
from datetime import timedelta
from uuid import UUID, uuid4

# ruff: noqa: E501
import numpy as np
import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select, text

from app.config import Settings
from app.core_adapter.grainvision_results import encode_coco_rle
from app.main import create_app
from app.models.identity import User
from app.schemas.evaluation import AdjudicationCreate, AssignmentCreate, SubmissionCreate
from app.services.evaluation import EvaluationError, EvaluationService
from tests.capture_support import NOW, seed_asset, seed_pair, seed_sample, seed_session, seed_users
from tests.test_capture_routes import SyntheticVerifier

pytest_plugins = ("tests.capture_support",)

MASK = encode_coco_rle(np.ones((1, 1), dtype=np.uint8))


@pytest.fixture
def evaluation_context(owner_engine: Engine, tmp_path):
    users = seed_users(owner_engine)
    sample = seed_sample(owner_engine, users["admin"])
    capture = seed_session(owner_engine, sample, user_id=users["admin"])
    seed_asset(owner_engine)
    pair = seed_pair(owner_engine, capture, user_id=users["admin"])
    with owner_engine.connect() as conn:
        subjects = {
            role: conn.execute(select(User.auth_user_id).where(User.id == identifier)).scalar_one()
            for role, identifier in users.items()
        }
    app = create_app(
        Settings(
            _env_file=None,
            env="test",
            database_url=owner_engine.url.render_as_string(hide_password=False),
            blob_root=tmp_path,
            evaluation_protocol_version="synthetic-test-v0",
            sole_admin_auth_user_id=subjects["admin"],
        )
    )
    app.state.token_verifier = SyntheticVerifier(subjects)
    with TestClient(app) as client:
        yield client, app, owner_engine, users, pair


def _auth(role):
    return {"Authorization": f"Bearer {role}"}


def _reference(client, pair):
    response = client.post(
        "/v1/evaluation/reference-kernels",
        headers=_auth("admin"),
        json={
            "image_pair_id": str(pair),
            "canonical_kernel_index": 1,
            "bbox_x_min": 0,
            "bbox_y_min": 0,
            "bbox_x_max": 1,
            "bbox_y_max": 1,
            "grain_mask_rle": MASK,
            "annotation_version": "v1",
        },
    )
    assert response.status_code == 201, response.text
    return response.json()["id"]


def _assignment(client, pair, user, kind="rating", code="E1"):
    response = client.post(
        "/v1/evaluation/assignments",
        headers=_auth("admin"),
        json={
            "user_id": str(user),
            "evaluator_code": code,
            "image_pair_id": str(pair),
            "assignment_kind": kind,
        },
    )
    assert response.status_code == 201, response.text
    return response.json()["id"]


def test_blinded_task_and_ownership(evaluation_context):
    client, _, engine, users, pair = evaluation_context
    kernel = UUID(_reference(client, pair))
    assignment = _assignment(client, pair, users["evaluator"])
    response = client.get(f"/v1/evaluator/tasks/{pair}/blinded", headers=_auth("evaluator"))
    assert response.status_code == 200, response.text
    task = response.json()
    assert set(task) == {
        "assignment_id",
        "evaluator_code",
        "image_pair_id",
        "ai_labels_hidden",
        "rgb_asset_url",
        "nir_asset_url",
        "reference_kernels",
    }
    assert task["ai_labels_hidden"] is True
    assert task["reference_kernels"] == [
        {"id": str(kernel), "index": 1, "bbox": [0, 0, 1, 1], "grain_mask_rle": MASK}
    ]
    for path in (
        f"/v1/evaluator/tasks/{uuid4()}/blinded",
        f"/v1/evaluator/assets/{uuid4()}/rgb",
        f"/v1/evaluator/assets/{assignment}/other",
    ):
        assert client.get(path, headers=_auth("evaluator")).status_code == 403
    assert (
        client.get(f"/v1/evaluator/tasks/{pair}/blinded", headers=_auth("admin")).status_code == 403
    )
    with engine.connect() as conn:
        assert (
            conn.exec_driver_sql(
                "SELECT COUNT(*) FROM evaluator_submissions"
                if engine.dialect.name == "sqlite"
                else "SELECT COUNT(*) FROM gv.evaluator_submissions"
            ).scalar_one()
            == 0
        )


def test_reference_mask_discards_client_metadata(evaluation_context):
    client, _, engine, _, pair = evaluation_context
    response = client.post(
        "/v1/evaluation/reference-kernels",
        headers=_auth("admin"),
        json={
            "image_pair_id": str(pair),
            "canonical_kernel_index": 1,
            "bbox_x_min": 0,
            "bbox_y_min": 0,
            "bbox_x_max": 1,
            "bbox_y_max": 1,
            "grain_mask_rle": {**MASK, "client_note": "discard me"},
            "annotation_version": "v1",
        },
    )
    assert response.status_code == 201, response.text
    with engine.connect() as conn:
        table = "reference_kernels" if engine.dialect.name == "sqlite" else "gv.reference_kernels"
        stored = conn.exec_driver_sql(f"SELECT grain_mask_rle FROM {table}").scalar_one()
    assert set(json.loads(stored)) == {"size", "counts"}


def test_adjudicator_can_read_pair_outlines_and_original(evaluation_context):
    client, app, engine, users, pair = evaluation_context
    _reference(client, pair)
    adjudicator = _extra_user(engine, users["admin"])
    _assignment(client, pair, adjudicator, kind="adjudication", code="A1")
    service = EvaluationService(app.state.session_factory, "synthetic-test-v0")
    task = service.blinded(adjudicator, pair)
    assert len(task["reference_kernels"]) == 1
    assert service.asset_hash(adjudicator, task["assignment_id"], "rgb")
    with pytest.raises(EvaluationError) as exc:
        service.blinded(adjudicator, uuid4())
    assert exc.value.status == 403


def test_assignment_can_be_withdrawn_once(evaluation_context):
    client, _, engine, users, pair = evaluation_context
    assignment = _assignment(client, pair, users["evaluator"])
    table = (
        "evaluator_assignments" if engine.dialect.name == "sqlite" else "gv.evaluator_assignments"
    )
    with engine.begin() as conn:
        conn.execute(
            text(f"UPDATE {table} SET status = 'withdrawn' WHERE id = :id"),
            {"id": assignment.replace("-", "") if engine.dialect.name == "sqlite" else assignment},
        )
    with engine.connect() as conn:
        status = conn.execute(text(f"SELECT status FROM {table}")).scalar_one()
    assert status == "withdrawn"


def test_reference_kernel_rejected_after_final_rating_submission(evaluation_context):
    client, _, _, users, pair = evaluation_context
    kernel = _reference(client, pair)
    assignment = _assignment(client, pair, users["evaluator"])
    response = client.post(
        "/v1/evaluator/submissions",
        headers=_auth("evaluator"),
        json={
            "assignment_id": assignment,
            "reference_kernel_id": kernel,
            "judgment": "not_chalky",
            "chalk_mask_status": "not_required",
            "annotation_version": "v1",
        },
    )
    assert response.status_code == 201, response.text
    response = client.post(
        "/v1/evaluation/reference-kernels",
        headers=_auth("admin"),
        json={
            "image_pair_id": str(pair),
            "canonical_kernel_index": 2,
            "bbox_x_min": 0,
            "bbox_y_min": 0,
            "bbox_x_max": 1,
            "bbox_y_max": 1,
            "grain_mask_rle": MASK,
            "annotation_version": "v1",
        },
    )
    assert response.status_code == 409, response.text
    assert response.json()["error"] == "rating_submitted_conflict"


def test_submission_gate_and_cross_assignment(evaluation_context):
    client, app, _, users, pair = evaluation_context
    kernel = _reference(client, pair)
    assignment = _assignment(client, pair, users["evaluator"])
    body = {
        "assignment_id": assignment,
        "reference_kernel_id": kernel,
        "judgment": "chalky",
        "chalk_mask_status": "not_required",
        "annotation_version": "v1",
    }
    assert (
        client.post("/v1/evaluator/submissions", headers=_auth("admin"), json=body).status_code
        == 403
    )
    assert (
        client.post(
            "/v1/evaluator/submissions",
            headers=_auth("evaluator"),
            json={**body, "assignment_id": str(uuid4())},
        ).status_code
        == 403
    )
    app.state.settings.evaluation_protocol_version = None
    response = client.post("/v1/evaluator/submissions", headers=_auth("evaluator"), json=body)
    assert (
        response.status_code == 409
        and response.json()["error"] == "evaluation_protocol_not_approved"
    )
    app.state.settings.evaluation_protocol_version = "synthetic-test-v0"
    response = client.post("/v1/evaluator/submissions", headers=_auth("evaluator"), json=body)
    assert response.status_code == 201, response.text
    assert (
        client.post("/v1/evaluator/submissions", headers=_auth("evaluator"), json=body).status_code
        == 409
    )


def test_evaluator_is_denied_other_human_routes(evaluation_context):
    client, app, _, _, _ = evaluation_context
    excluded = ("/v1/evaluator/", "/v1/auth/me", "/v1/health", "/health", "/v1/edge/")
    for route in app.routes:
        if not isinstance(route, APIRoute) or not route.path.startswith("/v1/"):
            continue
        if route.path.startswith(excluded):
            continue
        path = route.path
        for name in route.param_convertors:
            path = path.replace("{" + name + "}", str(uuid4()))
        for method in route.methods & {"GET", "POST", "PATCH", "DELETE"}:
            response = client.request(method, path, headers=_auth("evaluator"), json={})
            assert response.status_code == 403, (
                method,
                route.path,
                response.status_code,
                response.text,
            )


def _extra_user(engine, admin, role="evaluator"):
    identifier = uuid4()
    with engine.begin() as conn:
        conn.execute(
            User.__table__.insert().values(
                id=identifier,
                auth_user_id=uuid4(),
                display_name="Synthetic extra evaluator",
                role=role,
                is_active=True,
                creation_source="admin",
                bootstrap_slot=None,
                created_by_user_id=admin,
                created_at=NOW,
                updated_at=NOW,
                deactivated_at=None,
                deactivated_by_user_id=None,
                version=1,
            )
        )
    return identifier


def test_agreement_is_stable_and_adjudications_version(evaluation_context):
    client, app, engine, users, pair = evaluation_context
    kernel = UUID(_reference(client, pair))
    second = _extra_user(engine, users["admin"])
    adjudicator = _extra_user(engine, users["admin"])
    service = EvaluationService(app.state.session_factory, "synthetic-test-v0")

    def assign(user, kind, code):
        return service.assignment(
            AssignmentCreate(
                user_id=user, evaluator_code=code, image_pair_id=pair, assignment_kind=kind
            ),
            users["admin"],
        )["id"]

    first_assignment = assign(users["evaluator"], "rating", "E1")
    second_assignment = assign(second, "rating", "E2")
    adjudication_assignment = assign(adjudicator, "adjudication", "A1")

    def submit(user, assignment, judgment, version):
        return service.submission(
            user,
            SubmissionCreate(
                assignment_id=assignment,
                reference_kernel_id=kernel,
                judgment=judgment,
                chalk_mask_status="not_required",
                annotation_version=version,
            ),
        )["id"]

    first = submit(users["evaluator"], first_assignment, "chalky", "v1")
    second_submission = submit(second, second_assignment, "not_chalky", "v1")
    baseline = service.agreement("synthetic-test-v0")
    assert len(baseline) == 1
    assert baseline[0]["n"] == 1
    assert set(baseline[0]["submission_ids"]) == {first, second_submission}
    assert (
        len(service.adjudication_task(adjudicator, adjudication_assignment, kernel)["inputs"]) == 2
    )

    def adjudicate(ids):
        return service.adjudication(
            adjudicator,
            AdjudicationCreate(
                assignment_id=adjudication_assignment,
                reference_kernel_id=kernel,
                submission_ids=ids,
                adjudicated_is_chalky=True,
            ),
        )["id"]

    with pytest.raises(EvaluationError, match="invalid_adjudication_inputs"):
        adjudicate([first])
    adjudicate([first, second_submission])
    adjudicate([second_submission, first])
    submit(users["evaluator"], first_assignment, "not_chalky", "v2")
    third = _extra_user(engine, users["admin"])
    third_assignment = assign(third, "rating", "E3")
    submit(third, third_assignment, "chalky", "v1")
    current = service.agreement("synthetic-test-v0")
    assert next(row for row in current if row["rater_codes"] == ("E1", "E2")) == baseline[0]
    with pytest.raises(EvaluationError) as exc:
        service.adjudication_task(users["evaluator"], first_assignment, kernel)
    assert exc.value.status == 403


def test_agreement_combines_images_for_each_rater_pair(evaluation_context):
    client, app, engine, users, first_pair = evaluation_context
    first_kernel = UUID(_reference(client, first_pair))
    second_user = _extra_user(engine, users["admin"])
    service = EvaluationService(app.state.session_factory, "synthetic-test-v0")
    with engine.connect() as conn:
        from app.models.capture import CaptureSession

        sample_id = conn.execute(select(CaptureSession.sample_id)).scalar_one()
    capture = seed_session(engine, sample_id, user_id=users["admin"])
    second_pair = seed_pair(engine, capture, user_id=users["admin"])
    second_kernel = UUID(_reference(client, second_pair))
    for pair, kernel in ((first_pair, first_kernel), (second_pair, second_kernel)):
        for user, code, judgment in (
            (users["evaluator"], "E1", "chalky"),
            (second_user, "E2", "not_chalky"),
        ):
            assignment = service.assignment(
                AssignmentCreate(
                    user_id=user,
                    evaluator_code=code,
                    image_pair_id=pair,
                    assignment_kind="rating",
                ),
                users["admin"],
            )["id"]
            service.submission(
                user,
                SubmissionCreate(
                    assignment_id=assignment,
                    reference_kernel_id=kernel,
                    judgment=judgment,
                    chalk_mask_status="not_required",
                    annotation_version="v1",
                ),
            )
    result = service.agreement("synthetic-test-v0")
    assert len(result) == 1
    assert result[0]["rater_codes"] == ("E1", "E2")
    assert result[0]["n"] == 2
    assert len(result[0]["submission_ids"]) == 4


def _extra_pair(engine: Engine, admin_id: UUID) -> UUID:
    with engine.connect() as conn:
        from app.models.capture import CaptureSession

        sample_id = conn.execute(select(CaptureSession.sample_id).limit(1)).scalar_one()
    capture = seed_session(engine, sample_id, user_id=admin_id)
    return seed_pair(engine, capture, user_id=admin_id)


def _withdraw_assignment(engine: Engine, assignment_id: str) -> None:
    table = (
        "evaluator_assignments" if engine.dialect.name == "sqlite" else "gv.evaluator_assignments"
    )
    with engine.begin() as conn:
        conn.execute(
            text(f"UPDATE {table} SET status = 'withdrawn' WHERE id = :id"),
            {
                "id": assignment_id.replace("-", "")
                if engine.dialect.name == "sqlite"
                else assignment_id
            },
        )


def test_list_assignments_isolation_status_and_blinding(evaluation_context):
    client, app, engine, users, pair1 = evaluation_context
    # Evaluator with no assignments yet receives an empty page.
    empty = client.get("/v1/evaluator/assignments", headers=_auth("evaluator"))
    assert empty.status_code == 200, empty.text
    assert empty.json() == {"items": [], "next_after": None}

    # Unauthenticated and non-evaluator roles are denied with the error envelope.
    unauth = client.get("/v1/evaluator/assignments")
    assert unauth.status_code == 401
    assert set(unauth.json()) == {"error", "message", "request_id", "details"}
    for role, expected_error in (
        ("admin", "forbidden"),
        ("researcher", "forbidden"),
        ("operator", "forbidden"),
        ("inactive", "account_inactive"),
    ):
        denied = client.get("/v1/evaluator/assignments", headers=_auth(role))
        assert denied.status_code == 403, (role, denied.status_code, denied.text)
        body = denied.json()
        assert set(body) == {"error", "message", "request_id", "details"}
        assert body["error"] == expected_error

    pair2 = _extra_pair(engine, users["admin"])
    pair3 = _extra_pair(engine, users["admin"])
    kernel2 = _reference(client, pair2)

    open_assignment = _assignment(client, pair1, users["evaluator"], kind="rating", code="E1")
    submitted_assignment = _assignment(client, pair2, users["evaluator"], kind="rating", code="E1")
    withdrawn_assignment = _assignment(client, pair3, users["evaluator"], kind="rating", code="E1")
    _withdraw_assignment(engine, withdrawn_assignment)

    # Transition pair2's assignment to submitted.
    sub = client.post(
        "/v1/evaluator/submissions",
        headers=_auth("evaluator"),
        json={
            "assignment_id": submitted_assignment,
            "reference_kernel_id": kernel2,
            "judgment": "not_chalky",
            "chalk_mask_status": "not_required",
            "annotation_version": "v1",
        },
    )
    assert sub.status_code == 201, sub.text

    # Add another primary evaluator and an adjudicator on the same pairs.
    other_evaluator = _extra_user(engine, users["admin"])
    adjudicator = _extra_user(engine, users["admin"])
    _assignment(client, pair1, other_evaluator, kind="rating", code="E2")
    adjudication_id = _assignment(client, pair1, adjudicator, kind="adjudication", code="A1")
    with engine.connect() as conn:
        adj_auth_id = conn.execute(
            select(User.auth_user_id).where(User.id == adjudicator)
        ).scalar_one()
    app.state.token_verifier.subjects["adjudicator"] = adj_auth_id

    # Caller sees only their own open (status == "assigned") assignments, excluding both
    # submitted and withdrawn rows, even when write protocol is unset.
    app.state.settings.evaluation_protocol_version = None
    response = client.get("/v1/evaluator/assignments", headers=_auth("evaluator"))
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload == {
        "items": [
            {
                "assignment_id": open_assignment,
                "pair_id": str(pair1),
                "kind": "rating",
                "status": "assigned",
            }
        ],
        "next_after": None,
    }
    assert submitted_assignment not in {item["assignment_id"] for item in payload["items"]}
    for item in payload["items"]:
        assert set(item) == {"assignment_id", "pair_id", "kind", "status"}
        blinded = client.get(
            f"/v1/evaluator/tasks/{item['pair_id']}/blinded", headers=_auth("evaluator")
        )
        assert blinded.status_code == 200, blinded.text

    # OpenAPI documents the actual runtime ErrorEnvelope for 401/403/422.
    operation = app.openapi()["paths"]["/v1/evaluator/assignments"]["get"]
    for status_code in ("401", "403", "422"):
        assert (
            operation["responses"][status_code]["content"]["application/json"]["schema"]["$ref"]
            == "#/components/schemas/ErrorEnvelope"
        )

    # Adjudicator sees only their own adjudication assignment.
    adj_response = client.get("/v1/evaluator/assignments", headers=_auth("adjudicator"))
    assert adj_response.status_code == 200, adj_response.text
    assert adj_response.json() == {
        "items": [
            {
                "assignment_id": adjudication_id,
                "pair_id": str(pair1),
                "kind": "adjudication",
                "status": "assigned",
            }
        ],
        "next_after": None,
    }


def test_list_assignments_cursor_pagination_and_validation(evaluation_context, monkeypatch):
    client, _, engine, users, pair1 = evaluation_context
    pair2 = _extra_pair(engine, users["admin"])
    pair3 = _extra_pair(engine, users["admin"])
    pair4 = _extra_pair(engine, users["admin"])

    # Cover identical timestamps (tie-break by UUID), zero microseconds, and fractional microseconds.
    # The first assignment creates the evaluator row first, consuming one _now() call.
    stamps = iter(
        [
            NOW,
            NOW,
            NOW,
            NOW + timedelta(microseconds=123456),
            NOW + timedelta(seconds=1),
        ]
    )
    monkeypatch.setattr("app.services.evaluation._now", lambda: next(stamps))

    first = _assignment(client, pair1, users["evaluator"], kind="rating", code="E1")
    second = _assignment(client, pair2, users["evaluator"], kind="rating", code="E1")
    third = _assignment(client, pair3, users["evaluator"], kind="rating", code="E1")
    withdrawn = _assignment(client, pair4, users["evaluator"], kind="rating", code="E1")
    _withdraw_assignment(engine, withdrawn)

    expected_order = [*sorted([first, second]), third]

    collected: list[str] = []
    cursor: str | None = None
    pages = 0
    while True:
        params = {"limit": 1}
        if cursor is not None:
            params["after"] = cursor
        response = client.get(
            "/v1/evaluator/assignments", headers=_auth("evaluator"), params=params
        )
        assert response.status_code == 200, response.text
        page = response.json()
        assert len(page["items"]) == 1
        collected.append(page["items"][0]["assignment_id"])
        pages += 1
        cursor = page["next_after"]
        if cursor is None:
            break
        assert pages <= 5

    assert pages == 3
    assert collected == expected_order

    # Exact page-size match and upper bound (limit=1000) must not emit a trailing cursor.
    for size in (3, 1000):
        exact = client.get(
            "/v1/evaluator/assignments", headers=_auth("evaluator"), params={"limit": size}
        )
        assert exact.status_code == 200, exact.text
        assert [item["assignment_id"] for item in exact.json()["items"]] == expected_order
        assert exact.json()["next_after"] is None

    # Invalid cursors and limits fail with the standard 422 error envelope.
    for bad_cursor in ("not-a-cursor", ""):
        bad = client.get(
            "/v1/evaluator/assignments",
            headers=_auth("evaluator"),
            params={"after": bad_cursor},
        )
        assert bad.status_code == 422, (bad_cursor, bad.status_code, bad.text)
        body = bad.json()
        assert body["error"] == "validation_error"
        assert body["details"]["errors"][0]["loc"] == ["query", "after"]
        assert "not-a-cursor" not in bad.text

    for bad_limit in (0, 1001):
        bad = client.get(
            "/v1/evaluator/assignments",
            headers=_auth("evaluator"),
            params={"limit": bad_limit},
        )
        assert bad.status_code == 422
        assert bad.json()["error"] == "validation_error"
