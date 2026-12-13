"""Navigation read routes: GET /v1/sessions?sample_id= and GET /v1/sessions/{id}/pairs."""

from __future__ import annotations

from datetime import timedelta
from uuid import uuid4

from sqlalchemy import Engine

from app.models.capture import ImagePair
from tests.capture_support import NOW, seed_asset, seed_device, seed_sample, seed_session
from tests.test_capture_routes import _assert_envelope, _headers, route_context  # noqa: F401

pytest_plugins = ("tests.capture_support",)


def _seed_pair_frame(
    engine: Engine, session_id, *, frame_index: int, rgb_sha: str, user_id, offset_s: int
):
    pair_id = uuid4()
    with engine.begin() as conn:
        conn.execute(
            ImagePair.__table__.insert().values(
                id=pair_id,
                session_id=session_id,
                frame_index=frame_index,
                rgb_sha256=rgb_sha,
                nir_sha256=None,
                width_px=20,
                height_px=20,
                captured_at=None,
                pairing_method="sequential_capture",
                camera_telemetry_json=None,
                qc_status="passed",
                qc_report_json=None,
                source_manifest_sha256=None,
                ingested_via="api_upload",
                ingested_by_user_id=user_id,
                ingested_by_device_id=None,
                created_at=NOW + timedelta(seconds=offset_s),
            )
        )
    return pair_id


def test_list_sessions_filter_paging_and_operator_scope(route_context):  # noqa: F811
    client = route_context["client"]
    engine: Engine = route_context["app"].state.db_engine
    users = route_context["users"]
    sample_a = route_context["sample"]
    admin_session = route_context["session"]

    sample_b = seed_sample(engine, users["admin"])
    device_id = seed_device(engine, users["admin"])
    op_session_1 = seed_session(engine, sample_a, user_id=users["operator"])
    op_session_2 = seed_session(engine, sample_b, user_id=users["operator"])
    device_session = seed_session(
        engine,
        sample_a,
        device_id=device_id,
        device_creator_id=device_id,
        capture_source="pi5_conveyor_v2",
    )

    # Admin sees all sessions and can filter by sample_id.
    all_admin = client.get("/v1/sessions", headers=_headers("admin"))
    assert all_admin.status_code == 200, all_admin.text
    assert {item["session_id"] for item in all_admin.json()["items"]} == {
        str(admin_session),
        str(op_session_1),
        str(op_session_2),
        str(device_session),
    }

    sample_a_resp = client.get(
        "/v1/sessions", params={"sample_id": str(sample_a)}, headers=_headers("researcher")
    )
    assert sample_a_resp.status_code == 200
    assert {item["session_id"] for item in sample_a_resp.json()["items"]} == {
        str(admin_session),
        str(op_session_1),
        str(device_session),
    }
    by_id = {item["session_id"]: item for item in sample_a_resp.json()["items"]}
    assert by_id[str(device_session)]["created_by_display_name"] is None
    assert by_id[str(admin_session)]["created_by_display_name"] == "Synthetic admin"
    assert "region" not in by_id[str(admin_session)]

    # Cursor pagination with sample_id filter has no duplicates or gaps.
    seen = []
    cursor = None
    while True:
        page_resp = client.get(
            "/v1/sessions",
            params={
                "sample_id": str(sample_a),
                "limit": 1,
                **({"after": cursor} if cursor else {}),
            },
            headers=_headers("admin"),
        )
        assert page_resp.status_code == 200
        page = page_resp.json()
        seen.extend(item["session_id"] for item in page["items"])
        cursor = page["next_after"]
        if cursor is None:
            break
    assert len(seen) == 3
    assert set(seen) == {str(admin_session), str(op_session_1), str(device_session)}

    # Operator sees only sessions they created or operate.
    op_all = client.get("/v1/sessions", headers=_headers("operator"))
    assert op_all.status_code == 200
    assert {item["session_id"] for item in op_all.json()["items"]} == {
        str(op_session_1),
        str(op_session_2),
    }
    op_filtered = client.get(
        "/v1/sessions", params={"sample_id": str(sample_a)}, headers=_headers("operator")
    )
    assert [item["session_id"] for item in op_filtered.json()["items"]] == [str(op_session_1)]

    # Unknown sample_id returns an empty page.
    empty = client.get(
        "/v1/sessions", params={"sample_id": str(uuid4())}, headers=_headers("admin")
    )
    assert empty.status_code == 200 and empty.json() == {"items": [], "next_after": None}

    # Invalid cursor returns 422 envelope.
    bad_cursor = client.get(
        "/v1/sessions", params={"after": "not-a-cursor"}, headers=_headers("admin")
    )
    assert bad_cursor.status_code == 422
    _assert_envelope(bad_cursor, "validation_error")

    # Role checks.
    assert client.get("/v1/sessions", headers=_headers("evaluator")).status_code == 403
    assert client.get("/v1/sessions").status_code == 401


def test_list_session_pairs_paging_and_authorization(route_context):  # noqa: F811
    client = route_context["client"]
    engine: Engine = route_context["app"].state.db_engine
    users = route_context["users"]
    sample_id = route_context["sample"]
    admin_session = route_context["session"]

    op_session = seed_session(engine, sample_id, user_id=users["operator"])
    empty_session = seed_session(engine, sample_id, user_id=users["admin"])
    sha = seed_asset(engine)

    p0 = _seed_pair_frame(
        engine, op_session, frame_index=0, rgb_sha=sha, user_id=users["operator"], offset_s=1
    )
    p1 = _seed_pair_frame(
        engine, op_session, frame_index=1, rgb_sha=sha, user_id=users["operator"], offset_s=2
    )
    p2 = _seed_pair_frame(
        engine, op_session, frame_index=2, rgb_sha=sha, user_id=users["operator"], offset_s=3
    )
    _seed_pair_frame(
        engine, admin_session, frame_index=0, rgb_sha=sha, user_id=users["admin"], offset_s=4
    )

    # Walk all pages for operator's own session.
    seen = []
    cursor = None
    while True:
        resp = client.get(
            f"/v1/sessions/{op_session}/pairs",
            params={"limit": 2, **({"after": cursor} if cursor else {})},
            headers=_headers("operator"),
        )
        assert resp.status_code == 200, resp.text
        page = resp.json()
        seen.extend(item["image_pair_id"] for item in page["items"])
        cursor = page["next_after"]
        if cursor is None:
            break
    assert seen == [str(p0), str(p1), str(p2)]

    # Staff can read any session's pairs.
    staff_resp = client.get(f"/v1/sessions/{op_session}/pairs", headers=_headers("researcher"))
    assert staff_resp.status_code == 200 and len(staff_resp.json()["items"]) == 3

    # Empty session returns empty page.
    empty = client.get(f"/v1/sessions/{empty_session}/pairs", headers=_headers("admin"))
    assert empty.status_code == 200 and empty.json() == {"items": [], "next_after": None}

    # Operator cannot list pairs on another user's session (403 forbidden).
    denied = client.get(f"/v1/sessions/{admin_session}/pairs", headers=_headers("operator"))
    assert denied.status_code == 403
    _assert_envelope(denied, "forbidden")

    # Unknown session returns 404.
    missing = client.get(f"/v1/sessions/{uuid4()}/pairs", headers=_headers("admin"))
    assert missing.status_code == 404
    _assert_envelope(missing, "not_found")

    # Invalid cursor returns 422.
    bad = client.get(
        f"/v1/sessions/{op_session}/pairs",
        params={"after": "bad-cursor"},
        headers=_headers("admin"),
    )
    assert bad.status_code == 422
    _assert_envelope(bad, "validation_error")

    # Evaluator and unauthenticated are rejected.
    assert (
        client.get(f"/v1/sessions/{op_session}/pairs", headers=_headers("evaluator")).status_code
        == 403
    )
    assert client.get(f"/v1/sessions/{op_session}/pairs").status_code == 401


def test_session_detail_enforces_operator_ownership(route_context, monkeypatch):  # noqa: F811
    from app.services import capture_registry

    client = route_context["client"]
    engine: Engine = route_context["app"].state.db_engine
    users = route_context["users"]
    admin_session = route_context["session"]
    own_session = seed_session(engine, route_context["sample"], user_id=users["operator"])

    audited = []
    monkeypatch.setattr(
        capture_registry, "_best_effort_denial", lambda *args, **kwargs: audited.append(args)
    )

    denied = client.get(f"/v1/sessions/{admin_session}", headers=_headers("operator"))
    assert denied.status_code == 403
    _assert_envelope(denied, "forbidden")
    assert len(audited) == 1

    own = client.get(f"/v1/sessions/{own_session}", headers=_headers("operator"))
    assert own.status_code == 200 and own.json()["session_id"] == str(own_session)

    missing = client.get(f"/v1/sessions/{uuid4()}", headers=_headers("operator"))
    assert missing.status_code == 404
    _assert_envelope(missing, "not_found")
    assert len(audited) == 1

    for role in ("admin", "researcher"):
        staff = client.get(f"/v1/sessions/{admin_session}", headers=_headers(role))
        assert staff.status_code == 200
    assert len(audited) == 1
