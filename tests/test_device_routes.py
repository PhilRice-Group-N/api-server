"""Human device routes and the scoped session creator path."""

from __future__ import annotations

from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.config import Settings
from app.main import create_app
from app.models.devices import DeviceCredential
from app.models.identity import AuditEvent, User
from app.services.device_credentials import DeviceCredentialService
from tests.capture_support import NOW, seed_device, seed_sample, seed_users
from tests.test_capture_routes import SyntheticVerifier

pytest_plugins = ("tests.capture_support",)


@pytest.fixture
def context(owner_engine):
    users = seed_users(owner_engine)
    sample = seed_sample(owner_engine, users["admin"])
    device = seed_device(owner_engine, users["admin"])
    other = seed_device(owner_engine, users["admin"])
    with owner_engine.connect() as conn:
        subjects = {
            role: conn.execute(select(User.auth_user_id).where(User.id == identifier)).scalar_one()
            for role, identifier in users.items()
        }
    settings = Settings(
        _env_file=None,
        env="test",
        database_url=owner_engine.url.render_as_string(hide_password=False),
        device_secret_pepper="synthetic-test-pepper",
        sole_admin_auth_user_id=subjects["admin"],
    )
    app = create_app(settings)
    app.state.token_verifier = SyntheticVerifier(subjects)
    with TestClient(app) as client:
        yield (
            client,
            DeviceCredentialService(owner_engine, "synthetic-test-pepper"),
            users,
            sample,
            device,
            other,
        )


def test_role_matrix_and_secret_free_metadata(context) -> None:
    client, service, users, _, device, _ = context
    body = {
        "display_name": "New device",
        "hardware_profile": "legacy_rpi_noir",
        "hal_mode": "legacy_pi",
    }
    for role in ("researcher", "operator", "evaluator"):
        assert (
            client.post(
                "/v1/devices", headers={"Authorization": f"Bearer {role}"}, json=body
            ).status_code
            == 403
        )
    response = client.post("/v1/devices", headers={"Authorization": "Bearer admin"}, json=body)
    assert response.status_code == 201, response.text
    assert set(response.json()) == {
        "id",
        "display_name",
        "hardware_profile",
        "hal_mode",
        "status",
        "last_seen_at",
        "retired_at",
    }
    for role in ("admin", "researcher", "operator"):
        assert (
            client.get("/v1/devices", headers={"Authorization": f"Bearer {role}"}).status_code
            == 200
        )
        assert (
            client.get(
                f"/v1/devices/{device}", headers={"Authorization": f"Bearer {role}"}
            ).status_code
            == 200
        )
    assert (
        client.get("/v1/devices", headers={"Authorization": "Bearer evaluator"}).status_code == 403
    )
    assert client.get("/v1/devices").status_code == 401
    credential_id, token = service.issue(device, users["admin"])
    result = client.get(
        f"/v1/devices/{device}/credentials", headers={"Authorization": "Bearer admin"}
    )
    assert result.status_code == 200
    assert set(result.json()[0]) == {
        "id",
        "device_id",
        "created_by_user_id",
        "created_at",
        "expires_at",
        "revoked_at",
    }
    assert token not in result.text and "secret_hash" not in result.text
    assert (
        client.delete(
            f"/v1/devices/{device}/credentials/{credential_id}",
            headers={"Authorization": "Bearer researcher"},
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"/v1/devices/{device}/credentials/{credential_id}",
            headers={"Authorization": "Bearer admin"},
        ).status_code
        == 204
    )


def test_device_auth_session_scope_and_uniform_errors(context) -> None:
    client, service, users, sample, device, other = context
    credential_id, token = service.issue(device, users["admin"])
    headers = {"X-Device-ID": str(device), "X-Device-Token": token}
    body = {
        "sample_id": str(sample),
        "capture_source": "dataset_replay",
        "device_id": str(device),
        "started_at": NOW.isoformat(),
        "session_id": str(uuid4()),
    }
    good = client.post("/v1/sessions", headers=headers, json=body)
    assert good.status_code == 201, good.text
    assert (
        client.post(
            "/v1/sessions",
            headers=headers,
            json={**body, "device_id": str(other), "session_id": str(uuid4())},
        ).status_code
        == 403
    )
    assert client.get("/v1/devices", headers=headers).status_code == 401
    failures = [
        {"X-Device-ID": str(other), "X-Device-Token": token},
        {"X-Device-ID": str(device), "X-Device-Token": "bad"},
        {"X-Device-ID": str(uuid4()), "X-Device-Token": token},
        {"X-Device-ID": "invalid-uuid", "X-Device-Token": token},
        {"X-Device-ID": str(device)},
        {**headers, "Authorization": "Bearer admin"},
    ]
    bodies = []
    for failed_headers in failures:
        response = client.post("/v1/sessions", headers=failed_headers, json=body)
        assert response.status_code == 401, response.text
        result = response.json()
        assert result["error"] == "device_unauthorized"
        bodies.append((result["error"], result["message"], result["details"]))
    assert all(item == bodies[0] for item in bodies)
    service.revoke(device, credential_id, users["admin"])
    revoked = client.post("/v1/sessions", headers=headers, json=body)
    assert revoked.status_code == 401
    assert (
        revoked.json()["error"],
        revoked.json()["message"],
        revoked.json()["details"],
    ) == bodies[0]
    _, replacement = service.issue(device, users["admin"])
    service.retire(device, users["admin"])
    retired = client.post(
        "/v1/sessions", headers={**headers, "X-Device-Token": replacement}, json=body
    )
    assert retired.status_code == 401
    assert (
        retired.json()["error"],
        retired.json()["message"],
        retired.json()["details"],
    ) == bodies[0]


def test_device_secret_never_logged_or_audited_and_scope_limited(context, caplog) -> None:
    client, service, users, sample, device, other = context
    caplog.set_level("DEBUG")
    credential_id, token = service.issue(device, users["admin"])
    _, rotated = service.issue(device, users["admin"], revoke_others=True)
    headers = {"X-Device-ID": str(device), "X-Device-Token": rotated}
    body = {
        "sample_id": str(sample),
        "capture_source": "dataset_replay",
        "device_id": str(device),
        "started_at": NOW.isoformat(),
        "session_id": str(uuid4()),
    }
    assert client.post("/v1/sessions", headers=headers, json=body).status_code == 201
    old = client.post(
        "/v1/sessions",
        headers={**headers, "X-Device-Token": token},
        json={**body, "session_id": str(uuid4())},
    )
    assert old.status_code == 401
    # A valid device credential never authorizes any route other than session creation.
    for method, path in (
        ("get", "/v1/devices"),
        ("get", f"/v1/devices/{device}"),
        ("get", f"/v1/devices/{device}/credentials"),
        ("get", f"/v1/sessions/{body['session_id']}"),
        ("delete", f"/v1/devices/{device}/credentials/{credential_id}"),
    ):
        assert getattr(client, method)(path, headers=headers).status_code == 401
    with service.engine.connect() as conn:
        details = conn.execute(select(AuditEvent.action, AuditEvent.detail_json)).all()
        hashes = conn.execute(select(DeviceCredential.secret_hash)).scalars().all()
    actions = {action for action, _ in details}
    assert {
        "device.credential_issued",
        "device.credential_revoked",
        "device.auth_failed",
    } <= actions
    haystack = caplog.text + repr(details)
    for secret in (token, rotated, "synthetic-test-pepper", *hashes):
        assert secret not in haystack
