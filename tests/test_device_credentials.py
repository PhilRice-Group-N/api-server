"""Credential issuance, verification, rotation, and retirement."""

from __future__ import annotations

import json
import secrets
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.models.devices import DeviceCredential
from app.models.identity import AuditEvent
from app.services.device_credentials import DeviceCredentialService, DeviceError
from scripts import provision_device
from tests.capture_support import NOW, seed_device, seed_users

pytest_plugins = ("tests.capture_support",)
VECTORS = json.loads((Path(__file__).parent / "contracts/device_auth_vectors.json").read_text())


def test_vector_limit_rotation_and_retire(owner_engine, monkeypatch) -> None:
    users = seed_users(owner_engine)
    device = seed_device(owner_engine, users["admin"])
    service = DeviceCredentialService(owner_engine, VECTORS["pepper"])
    original = secrets.token_bytes
    calls = 0

    def entropy(n):
        nonlocal calls
        calls += 1
        return bytes.fromhex(VECTORS["entropy_hex"]) if calls == 1 else original(n)

    monkeypatch.setattr("app.services.device_credentials.secrets.token_bytes", entropy)
    first_id, first_token = service.issue(device, users["admin"])
    assert first_token == VECTORS["token"]
    with owner_engine.connect() as conn:
        saved_hash = conn.execute(
            select(DeviceCredential.secret_hash).where(DeviceCredential.id == first_id)
        ).scalar_one()
    assert saved_hash == VECTORS["secret_hash"]
    assert service.verify(device, first_token).credential_id == first_id
    second_id, _ = service.issue(device, users["admin"])
    assert second_id != first_id
    with pytest.raises(DeviceError) as error:
        service.issue(device, users["admin"])
    assert error.value.code == "credential_limit_reached"
    third_id, third_token = service.issue(device, users["admin"], revoke_others=True)
    assert third_id not in {first_id, second_id}
    with pytest.raises(DeviceError) as error:
        service.verify(device, first_token)
    assert error.value.code == "device_unauthorized"
    assert service.verify(device, third_token).credential_id == third_id
    service.retire(device, users["admin"])
    with pytest.raises(DeviceError) as error:
        service.verify(device, third_token)
    assert error.value.code == "device_unauthorized"
    with owner_engine.connect() as conn:
        details = (
            conn.execute(select(AuditEvent.detail_json).where(AuditEvent.action.like("device.%")))
            .scalars()
            .all()
        )
    rendered = json.dumps(details)
    assert first_token not in rendered and third_token not in rendered
    assert VECTORS["pepper"] not in rendered and saved_hash not in rendered


def test_postgres_concurrent_limit(owner_engine) -> None:
    if owner_engine.dialect.name != "postgresql":
        return
    users = seed_users(owner_engine)
    device = seed_device(owner_engine, users["admin"])
    service = DeviceCredentialService(owner_engine, "synthetic-test-pepper")
    service.issue(device, users["admin"])

    def issue_one(_):
        try:
            service.issue(device, users["admin"])
            return "issued"
        except DeviceError as exc:
            return exc.code

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(issue_one, range(2)))
    assert sorted(results) == ["credential_limit_reached", "issued"]
    assert len([row for row in service.credentials(device) if row["revoked_at"] is None]) == 2


def test_expired_credential_does_not_count(owner_engine) -> None:
    users = seed_users(owner_engine)
    device = seed_device(owner_engine, users["admin"])
    service = DeviceCredentialService(owner_engine, VECTORS["pepper"])
    with owner_engine.begin() as conn:
        conn.execute(
            DeviceCredential.__table__.insert().values(
                id=uuid4(),
                device_id=device,
                secret_hash=VECTORS["secret_hash"],
                created_by_user_id=users["admin"],
                created_at=NOW,
                expires_at=NOW,
                revoked_at=None,
            )
        )
    with pytest.raises(DeviceError) as error:
        service.verify(device, VECTORS["token"])
    assert error.value.code == "device_unauthorized"
    with owner_engine.connect() as conn:
        reason = conn.execute(
            select(AuditEvent.detail_json).where(AuditEvent.action == "device.auth_failed")
        ).scalar_one()
    assert reason == {"reason": "expired"}
    service.issue(device, users["admin"])
    service.issue(device, users["admin"])
    with pytest.raises(DeviceError) as error:
        service.issue(device, users["admin"])
    assert error.value.code == "credential_limit_reached"


def test_cli_writes_secret_only_to_private_file(tmp_path, monkeypatch, capsys) -> None:
    destination = tmp_path / "device-token"
    identifier = uuid4()
    device = uuid4()
    actor = uuid4()
    engine = SimpleNamespace(dispose=lambda: None)
    monkeypatch.setattr(
        provision_device,
        "Settings",
        lambda: SimpleNamespace(
            device_secret_pepper=SimpleNamespace(get_secret_value=lambda: "test-pepper"),
            database_url=SimpleNamespace(get_secret_value=lambda: "sqlite:///test.db"),
        ),
    )
    monkeypatch.setattr(provision_device, "create_db_engine", lambda _: engine)
    monkeypatch.setattr(
        provision_device,
        "DeviceCredentialService",
        lambda *_: SimpleNamespace(issue=lambda *_args, **_kwargs: (identifier, VECTORS["token"])),
    )
    monkeypatch.setattr(
        "sys.argv",
        [
            "provision_device",
            "issue",
            "--device-id",
            str(device),
            "--actor-user-id",
            str(actor),
            "--output",
            str(destination),
        ],
    )
    provision_device.main()
    assert capsys.readouterr().out.strip() == str(identifier)
    assert destination.read_text().strip() == VECTORS["token"]
    assert destination.stat().st_mode & 0o777 == 0o600
