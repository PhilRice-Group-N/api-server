"""Credential issuance, verification, rotation, and retirement."""

from __future__ import annotations

import json
import logging
import secrets
import sys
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


@pytest.mark.parametrize(
    ("command", "extra"),
    [
        ("issue", ["--output", "token"]),
        ("issue", ["--authorization-ref", "  ", "--output", "token"]),
        ("issue", ["--authorization-ref", "OPS-8"]),
        ("issue", ["--authorization-ref", "OPS-8", "--output", "token"]),
        ("revoke", []),
        ("revoke", ["--authorization-ref", "  "]),
    ],
)
def test_hosted_cli_refuses_before_connecting(command, extra, monkeypatch, capsys, tmp_path):
    url = "postgresql+psycopg://operator:synthetic-password@pooler.invalid:5432/gv?sslmode=require"
    monkeypatch.setattr(
        provision_device,
        "Settings",
        lambda: SimpleNamespace(
            device_secret_pepper=SimpleNamespace(get_secret_value=lambda: "synthetic-pepper"),
            database_url=SimpleNamespace(get_secret_value=lambda: url),
        ),
    )

    def fail_engine(*_args, **_kwargs):
        raise AssertionError("database connection attempted")

    monkeypatch.setattr(provision_device, "create_db_engine", fail_engine)
    args = [
        "provision_device",
        command,
        "--device-id",
        str(uuid4()),
        "--actor-user-id",
        str(uuid4()),
        "--hosted",
        *extra,
    ]
    if command == "revoke":
        args += ["--credential-id", str(uuid4())]
    monkeypatch.setattr(sys, "argv", args)
    with pytest.raises(SystemExit, match="1"):
        provision_device.main()
    output = capsys.readouterr()
    assert output.out == ""
    for secret in (url, "synthetic-password", "synthetic-pepper"):
        assert secret not in output.err


@pytest.mark.parametrize(
    ("host", "port", "command"),
    [
        ("db.example.invalid", 5432, "issue"),
        ("synthetic.pooler.supabase.com", 6543, "revoke"),
    ],
)
def test_hosted_cli_refuses_non_session_pooler_before_connecting(
    host, port, command, tmp_path, monkeypatch, capsys
):
    cert = tmp_path / "root.pem"
    cert.write_text("Synthetic certificate; no connection is made.")
    url = (
        f"postgresql+psycopg://operator:synthetic-password@{host}:{port}/gv"
        f"?sslmode=verify-full&sslrootcert={cert}"
    )
    monkeypatch.setattr(
        provision_device,
        "Settings",
        lambda: SimpleNamespace(
            device_secret_pepper=SimpleNamespace(get_secret_value=lambda: "synthetic-pepper"),
            database_url=SimpleNamespace(get_secret_value=lambda: url),
        ),
    )
    calls = []

    def fail_engine(*_args, **_kwargs):
        calls.append(True)
        raise AssertionError("database connection attempted")

    monkeypatch.setattr(provision_device, "create_db_engine", fail_engine)
    args = [
        "provision_device",
        command,
        "--device-id",
        str(uuid4()),
        "--actor-user-id",
        str(uuid4()),
        "--hosted",
        "--authorization-ref",
        "OPS-8",
    ]
    if command == "issue":
        args += ["--output", str(tmp_path / "token")]
    else:
        args += ["--credential-id", str(uuid4())]
    monkeypatch.setattr(sys, "argv", args)
    with pytest.raises(SystemExit, match="1"):
        provision_device.main()
    assert calls == []
    output = capsys.readouterr()
    assert output.out == ""
    for secret in (url, "synthetic-password", "synthetic-pepper", host):
        assert secret not in output.err


@pytest.mark.parametrize("live_port", [5432, 6543])
def test_hosted_cli_checks_port_and_private_output(
    live_port, tmp_path, monkeypatch, capsys, caplog
):
    destination = tmp_path / "device-token"
    identifier = uuid4()
    token = "synthetic-device-token"
    url = "postgresql+psycopg://operator:synthetic-password@synthetic.pooler.supabase.com:5432/gv"
    monkeypatch.setattr(
        provision_device,
        "Settings",
        lambda: SimpleNamespace(
            device_secret_pepper=SimpleNamespace(get_secret_value=lambda: "synthetic-pepper"),
            database_url=SimpleNamespace(get_secret_value=lambda: url),
        ),
    )
    monkeypatch.setattr(
        provision_device,
        "validate_local_target",
        lambda *_args, **_kwargs: (
            provision_device.parse_database_url(url),
            5432,
            {"sslmode": "verify-full"},
        ),
    )
    logger = logging.getLogger("psycopg")
    was_disabled = logger.disabled
    observed = []

    class Connection:
        connection = SimpleNamespace(
            driver_connection=SimpleNamespace(info=SimpleNamespace(port=live_port))
        )

        def __enter__(self):
            observed.append(logger.disabled)
            logger.warning("driver diagnostic for %s", url)
            return self

        def __exit__(self, *_args):
            return False

    engine = SimpleNamespace(connect=Connection, dispose=lambda: None)

    def create_engine(_url, *, connect_args):
        assert connect_args == {"sslmode": "verify-full"}
        return engine

    def issue(*_args, **_kwargs):
        observed.append(logger.disabled)
        return identifier, token

    monkeypatch.setattr(provision_device, "create_db_engine", create_engine)
    monkeypatch.setattr(
        provision_device,
        "DeviceCredentialService",
        lambda *_args: SimpleNamespace(issue=issue),
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "provision_device",
            "issue",
            "--device-id",
            str(uuid4()),
            "--actor-user-id",
            str(uuid4()),
            "--hosted",
            "--authorization-ref",
            "OPS-8",
            "--output",
            str(destination),
        ],
    )
    try:
        logger.disabled = False
        if live_port != 5432:
            with pytest.raises(SystemExit, match="1"):
                provision_device.main()
            assert not destination.exists()
        else:
            provision_device.main()
            assert destination.read_text() == token + "\n"
            assert destination.stat().st_mode & 0o777 == 0o600
        assert logger.disabled is False
        assert observed == [True] if live_port != 5432 else [True, True]
    finally:
        logger.disabled = was_disabled
    output = capsys.readouterr()
    assert output.out == (str(identifier) + "\n" if live_port == 5432 else "")
    assert output.err == "" if live_port == 5432 else "refused" in output.err
    for secret in (url, "synthetic-password", "synthetic-pepper", token):
        assert secret not in output.out + output.err + caplog.text
