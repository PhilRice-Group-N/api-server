"""Provisional D7 capture HTTP contract, roles, and PostgreSQL runtime flow."""

from __future__ import annotations

from datetime import timedelta
from uuid import UUID, uuid4

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select

from app.config import Settings
from app.domain.identity_contract import TokenFailure, VerifiedToken
from app.main import create_app
from app.models.identity import User
from app.schemas.capture import CultivarResponse, SampleResponse, SessionResponse
from tests.capture_support import NOW, seed_device, seed_sample, seed_session, seed_users

pytest_plugins = ("tests.capture_support",)


class SyntheticVerifier:
    def __init__(self, subjects: dict[str, UUID]) -> None:
        self.subjects = subjects

    def verify(self, authorization: str | None) -> VerifiedToken:
        if authorization is None:
            raise TokenFailure("missing")
        if not authorization.startswith("Bearer "):
            raise TokenFailure("malformed")
        token = authorization.removeprefix("Bearer ")
        if token not in self.subjects:
            raise TokenFailure("invalid")
        return VerifiedToken(self.subjects[token], "synthetic-session", NOW + timedelta(days=1))


@pytest.fixture
def route_context(owner_engine: Engine):
    users = seed_users(owner_engine)
    sample = seed_sample(owner_engine, users["admin"])
    session = seed_session(owner_engine, sample, user_id=users["admin"])
    with owner_engine.connect() as conn:
        auth_subjects = {
            role: conn.execute(select(User.auth_user_id).where(User.id == identifier)).scalar_one()
            for role, identifier in users.items()
        }
    auth_subjects["not_provisioned"] = uuid4()
    settings = Settings(
        _env_file=None,
        env="test",
        database_url=owner_engine.url.render_as_string(hide_password=False),
        sole_admin_auth_user_id=auth_subjects["admin"],
    )
    app = create_app(settings)
    app.state.token_verifier = SyntheticVerifier(auth_subjects)
    with TestClient(app) as client:
        yield {"client": client, "app": app, "users": users, "sample": sample, "session": session}


def _headers(role: str) -> dict[str, str]:
    return {} if role == "unauthenticated" else {"Authorization": f"Bearer {role}"}


def _assert_envelope(response, code: str) -> None:
    body = response.json()
    assert set(body) == {"error", "message", "request_id", "details"}
    assert body["error"] == code
    assert body["request_id"].startswith("req_")
    assert isinstance(body["details"], dict)


@pytest.mark.parametrize(
    "role",
    [
        "admin",
        "researcher",
        "operator",
        "evaluator",
        "unauthenticated",
        "inactive",
        "not_provisioned",
    ],
)
def test_every_capture_route_role_matrix(route_context, role: str) -> None:
    client = route_context["client"]
    sample_id = route_context["sample"]
    session_id = route_context["session"]
    routes = (
        ("POST", "/v1/cultivars", {"nsic_code": f"NSIC-{role}"}, {"admin", "researcher"}),
        ("GET", "/v1/cultivars", None, {"admin", "researcher", "operator"}),
        (
            "POST",
            "/v1/samples",
            {
                "sample_id": str(uuid4()),
                "sample_code": f"BAG-{role}",
                "is_pilot": True,
            },
            {"admin", "researcher", "operator"},
        ),
        ("GET", "/v1/samples", None, {"admin", "researcher", "operator"}),
        ("GET", f"/v1/samples/{sample_id}", None, {"admin", "researcher", "operator"}),
        (
            "POST",
            "/v1/sessions",
            {
                "session_id": str(uuid4()),
                "sample_id": str(sample_id),
                "capture_source": "dataset_replay",
                "started_at": NOW.isoformat(),
            },
            {"admin", "researcher", "operator"},
        ),
        # The fixture session is admin-created: operators may only read their own sessions.
        ("GET", f"/v1/sessions/{session_id}", None, {"admin", "researcher"}),
    )
    for method, path, body, allowed in routes:
        response = client.request(method, path, headers=_headers(role), json=body)
        expected = (
            201
            if method == "POST" and role in allowed
            else 200
            if role in allowed
            else 401
            if role == "unauthenticated"
            else 403
        )
        assert response.status_code == expected, (role, method, path, response.text)
        if expected >= 400:
            code = (
                "not_authenticated"
                if expected == 401
                else "account_inactive"
                if role == "inactive"
                else "account_not_provisioned"
                if role == "not_provisioned"
                else "forbidden"
            )
            _assert_envelope(response, code)
    if role == "evaluator":
        for path in ("/v1/cultivars", "/v1/samples", "/v1/sessions"):
            invalid = client.post(path, headers=_headers(role), json={"unexpected": "sensitive"})
            assert invalid.status_code == 403
            _assert_envelope(invalid, "forbidden")


def test_response_dtos_errors_and_validation_locations(route_context) -> None:
    client = route_context["client"]
    headers = _headers("admin")
    cultivar = client.post("/v1/cultivars", headers=headers, json={"nsic_code": "NSIC Rc 222"})
    assert cultivar.status_code == 201
    cultivar_body = cultivar.json()
    CultivarResponse.model_validate(cultivar_body)
    assert set(cultivar_body) == {
        "cultivar_id",
        "nsic_code",
        "common_name",
        "grain_type",
        "created_at",
    }
    assert cultivar_body["common_name"] is None and cultivar_body["grain_type"] is None
    assert cultivar_body["created_at"].endswith("Z")
    sample_payload = {
        "sample_id": str(uuid4()),
        "sample_code": "BAG-CONTRACT",
        "cultivar_id": cultivar_body["cultivar_id"],
        "is_pilot": False,
    }
    sample = client.post("/v1/samples", headers=headers, json=sample_payload)
    assert sample.status_code == 201
    sample_body = sample.json()
    SampleResponse.model_validate(sample_body)
    assert set(sample_body) == {
        "sample_id",
        "sample_code",
        "cultivar_id",
        "is_pilot",
        "provenance_note",
        "created_by_user_id",
        "created_by_display_name",
        "created_at",
        "archived_at",
    }
    assert sample_body["provenance_note"] is None and sample_body["archived_at"] is None
    assert sample_body["created_by_display_name"] == "Synthetic admin"
    session_payload = {
        "session_id": str(uuid4()),
        "sample_id": sample_body["sample_id"],
        "capture_source": "dataset_replay",
        "started_at": NOW.isoformat(),
    }
    session = client.post("/v1/sessions", headers=headers, json=session_payload)
    assert session.status_code == 201
    session_body = session.json()
    SessionResponse.model_validate(session_body)
    assert set(session_body) == {
        "session_id",
        "sample_id",
        "device_id",
        "capture_source",
        "started_at",
        "notes",
        "created_by_user_id",
        "created_by_display_name",
        "created_by_device_id",
        "created_at",
    }
    assert session_body["device_id"] is None and session_body["notes"] is None
    assert session_body["created_by_device_id"] is None
    assert session_body["created_by_display_name"] == "Synthetic admin"
    assert session_body["started_at"].endswith("Z")
    replay = client.post("/v1/sessions", headers=headers, json=session_payload)
    assert replay.status_code == 200 and replay.json() == session_body
    sample_replay = client.post("/v1/samples", headers=headers, json=sample_payload)
    assert sample_replay.status_code == 200 and sample_replay.json() == sample_body
    get_session = client.get(f"/v1/sessions/{session_body['session_id']}", headers=headers)
    assert get_session.status_code == 200 and get_session.json() == session_body
    device_id = seed_device(route_context["app"].state.db_engine, route_context["users"]["admin"])
    device_session_id = seed_session(
        route_context["app"].state.db_engine,
        route_context["sample"],
        device_id=device_id,
        device_creator_id=device_id,
        capture_source="pi5_conveyor_v2",
    )
    device_session = client.get(f"/v1/sessions/{device_session_id}", headers=headers)
    assert device_session.status_code == 200
    assert device_session.json()["created_by_display_name"] is None
    get_sample = client.get(f"/v1/samples/{sample_body['sample_id']}", headers=headers)
    assert get_sample.status_code == 200 and get_sample.json() == sample_body
    for method, path, body, loc in (
        ("GET", "/v1/samples/not-a-uuid", None, ["path", "sample_id"]),
        ("GET", "/v1/sessions/not-a-uuid", None, ["path", "session_id"]),
        ("GET", "/v1/samples?limit=0", None, ["query", "limit"]),
        (
            "POST",
            "/v1/samples",
            {"sample_id": "not-a-uuid", "sample_code": "X", "is_pilot": True},
            ["body", "sample_id"],
        ),
        (
            "POST",
            "/v1/sessions",
            {
                "sample_id": str(route_context["sample"]),
                "capture_source": "legacy_rpi_noir",
                "started_at": NOW.isoformat(),
            },
            ["body", "device_id"],
        ),
    ):
        response = client.request(method, path, headers=headers, json=body)
        assert response.status_code == 422, response.text
        _assert_envelope(response, "validation_error")
        assert any(item["loc"] == loc for item in response.json()["details"]["errors"])
    secret = "never-echo-this-value"
    extra = client.post("/v1/cultivars", headers=headers, json={"nsic_code": "X", secret: secret})
    assert extra.status_code == 422
    assert secret not in extra.text
    duplicate = client.post("/v1/cultivars", headers=headers, json={"nsic_code": "NSIC Rc 222"})
    assert duplicate.status_code == 409
    _assert_envelope(duplicate, "cultivar_exists")
    missing = client.get(f"/v1/sessions/{uuid4()}", headers=headers)
    assert missing.status_code == 404
    _assert_envelope(missing, "not_found")


def test_openapi_bearer_and_route_roles(route_context) -> None:
    app = route_context["app"]
    schema = app.openapi()
    assert "HTTPBearer" in schema["components"]["securitySchemes"]
    expected = {
        ("POST", "/v1/cultivars"): frozenset({"admin", "researcher"}),
        ("GET", "/v1/cultivars"): frozenset({"admin", "researcher", "operator"}),
        ("POST", "/v1/samples"): frozenset({"admin", "researcher", "operator"}),
        ("GET", "/v1/samples"): frozenset({"admin", "researcher", "operator"}),
        ("GET", "/v1/samples/{sample_id}"): frozenset({"admin", "researcher", "operator"}),
        ("POST", "/v1/sessions"): frozenset({"admin", "researcher", "operator"}),
        ("GET", "/v1/sessions/{session_id}"): frozenset({"admin", "researcher", "operator"}),
    }
    declared = {}
    for entry in app.routes:
        for route in getattr(getattr(entry, "original_router", None), "routes", (entry,)):
            if not isinstance(route, APIRoute) or (route.methods, route.path) == (None, None):
                continue
            key = (next(iter(route.methods)), route.path)
            if key not in expected:
                continue
            stack = list(route.dependant.dependencies)
            roles = None
            while stack:
                dep = stack.pop()
                roles = getattr(dep.call, "allowed_roles", None)
                if roles is not None:
                    break
                stack.extend(dep.dependencies)
            declared[key] = roles
    assert declared == expected
    for method, path in expected:
        operation = schema["paths"][path][method.lower()]
        assert operation["security"] == [{"HTTPBearer": []}]


def test_postgres_runtime_end_to_end(owner_engine: Engine) -> None:
    if owner_engine.dialect.name != "postgresql":
        return
    users = seed_users(owner_engine)
    with owner_engine.connect() as conn:
        auth_subject = conn.execute(
            select(User.auth_user_id).where(User.id == users["admin"])
        ).scalar_one()
    runtime_url = owner_engine.url.set(username="gv_api", password="gv_api_local_only_not_for_prod")
    settings = Settings(
        _env_file=None,
        env="test",
        database_url=runtime_url.render_as_string(hide_password=False),
        database_migration_url=owner_engine.url.render_as_string(hide_password=False),
        sole_admin_auth_user_id=auth_subject,
    )
    app = create_app(settings)
    app.state.token_verifier = SyntheticVerifier({"admin": auth_subject})
    with TestClient(app) as client:
        headers = _headers("admin")
        cultivar = client.post("/v1/cultivars", headers=headers, json={"nsic_code": "NSIC Rc 888"})
        assert cultivar.status_code == 201, cultivar.text
        sample = client.post(
            "/v1/samples",
            headers=headers,
            json={
                "sample_code": "PG-RUNTIME-BAG",
                "cultivar_id": cultivar.json()["cultivar_id"],
                "is_pilot": False,
            },
        )
        assert sample.status_code == 201, sample.text
        session_body = {
            "sample_id": sample.json()["sample_id"],
            "capture_source": "dataset_replay",
            "started_at": NOW.isoformat(),
        }
        session = client.post("/v1/sessions", headers=headers, json=session_body)
        assert session.status_code == 201, session.text
        replay = client.post(
            "/v1/sessions",
            headers=headers,
            json={
                **session_body,
                "session_id": session.json()["session_id"],
            },
        )
        assert replay.status_code == 200, replay.text
        fetched = client.get(f"/v1/sessions/{session.json()['session_id']}", headers=headers)
        assert fetched.status_code == 200 and fetched.json() == session.json()
        health = client.get("/v1/health")
        assert health.status_code == 200
        assert health.json()["alembic_up_to_date"] is True
        assert health.json()["alembic_current_revision"] == "0102_benchmarks"
