"""Validate both provisioning entry points without connecting to a remote database."""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from types import ModuleType
from unittest.mock import MagicMock
from urllib.parse import quote_plus, urlencode

import psycopg
import pytest

from scripts import provision_db_login, provision_runtime_group
from scripts.local_postgres import _ROUTING_ENV, ProvisioningError

_TARGET_HOST = "provisioning.invalid"
_URL_PASSWORD = "synthetic-admin-credential"
_LOGIN_PASSWORD = "synthetic-login-credential"
_URL = f"postgresql+psycopg://operator:{_URL_PASSWORD}@{_TARGET_HOST}/postgres"


@pytest.mark.parametrize(
    ("parameter", "unsafe_value"),
    [
        ("log_statement", "ddl"),
        ("log_min_duration_statement", "0"),
        ("log_min_duration_sample", "0"),
        ("log_transaction_sample_rate", "0.5"),
        ("log_min_error_statement", "error"),
        ("debug_print_parse", "on"),
        ("debug_print_rewritten", "on"),
    ],
)
def test_login_checks_all_effective_log_settings_after_successful_sets(parameter, unsafe_value):
    effective = {
        "log_statement": "none",
        "log_min_duration_statement": "-1",
        "log_min_duration_sample": "-1",
        "log_transaction_sample_rate": "0",
        "log_min_error_statement": "panic",
        "debug_print_parse": "off",
        "debug_print_rewritten": "off",
    }
    effective[parameter] = unsafe_value
    conn = MagicMock(spec=psycopg.Connection)
    conn.info.transaction_status = psycopg.pq.TransactionStatus.IDLE
    conn.autocommit = False
    conn.pgconn = MagicMock(spec=psycopg.pq.PGconn)
    role_lookup = MagicMock()
    role_lookup.fetchone.return_value = None
    conn.execute.side_effect = [
        None,
        [("log_transaction_sample_rate", "0")],
        role_lookup,
        *([None] * 7),
        list(effective.items()),
    ]

    with pytest.raises(ProvisioningError, match=f"unsafe {parameter} setting"):
        provision_db_login.provision_login(conn, "gv_api", _LOGIN_PASSWORD)

    assert conn.execute.call_count == 11
    statement, params = conn.execute.call_args.args
    assert "current_setting(parameter)" in statement
    assert params == (list(effective),)
    conn.pgconn.encrypt_password.assert_not_called()


@pytest.fixture(params=[provision_db_login, provision_runtime_group], ids=["login", "group"])
def provisioning_cli(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    """Pass a password via FD for the login command and intercept all database connections."""
    command: ModuleType = request.param
    connect = MagicMock()
    monkeypatch.setattr(psycopg, "connect", connect)
    for name in _ROUTING_ENV | {"PGLOADBALANCEHOSTS"}:
        monkeypatch.delenv(name, raising=False)
    provision = MagicMock()
    password_file = tmp_path / "password"
    password_file.write_text(f"{_LOGIN_PASSWORD}\n")
    with password_file.open() as fd:
        args = [command.__name__]
        if command is provision_db_login:
            monkeypatch.setattr(command, "provision_login", provision)
            args += ["--role", "gv_api", "--password-fd", str(fd.fileno())]
        else:
            monkeypatch.setattr(command, "provision_runtime_group", provision)

        def run(url: str, *flags: str) -> None:
            monkeypatch.setenv("GV_DATABASE_MIGRATION_URL", url)
            monkeypatch.setattr(sys, "argv", [*args, *flags])
            command.main()

        yield run, connect, provision, command


@pytest.fixture
def root_cert(tmp_path: Path) -> Path:
    path = tmp_path / "test root.pem"
    path.write_text("Certificate loading is delegated to libpq.")
    return path


@pytest.mark.parametrize(
    ("flags", "query", "diagnostic"),
    [
        (["--hosted"], {}, "non-empty --authorization-ref"),
        (["--hosted", "--authorization-ref", "  "], {}, "non-empty --authorization-ref"),
        ([], {}, "explicit loopback"),
        (["--authorization-ref", "OPS-8"], {}, "explicit loopback"),
        (["--hosted", "--authorization-ref", "OPS-8"], {}, "sslmode=verify-full"),
        (
            ["--hosted", "--authorization-ref", "OPS-8"],
            {"sslmode": "verify-full"},
            "readable sslrootcert",
        ),
    ],
)
def test_provisioning_cli_refuses_before_connecting(
    provisioning_cli, capsys, flags, query, diagnostic
):
    run, connect, provision, _ = provisioning_cli
    url = f"{_URL}?{urlencode(query)}" if query else _URL
    with pytest.raises(SystemExit) as exc:
        run(url, *flags)

    assert exc.value.code == 1
    connect.assert_not_called()
    provision.assert_not_called()
    output = capsys.readouterr()
    assert output.out == ""
    assert diagnostic in output.err
    for secret in (_URL_PASSWORD, _LOGIN_PASSWORD, _TARGET_HOST):
        assert secret not in output.err
        assert secret not in str(exc.value)


@pytest.mark.parametrize(
    ("option", "value", "diagnostic"),
    [
        ("sslmode", "require", "sslmode=verify-full"),
        ("sslmode", "prefer", "sslmode=verify-full"),
        ("sslmode", "verify-ca", "sslmode=verify-full"),
        ("sslrootcert", "/no-such-file/synthetic-root", "readable sslrootcert"),
        ("hostaddr", "127.0.0.1", "only accepts sslmode and sslrootcert"),
        ("gssencmode", "prefer", "only accepts sslmode and sslrootcert"),
    ],
)
def test_hosted_tls_and_query_restrictions(
    provisioning_cli, root_cert, capsys, option, value, diagnostic
):
    run, connect, _, _ = provisioning_cli
    query = {"sslmode": "verify-full", "sslrootcert": str(root_cert), option: value}
    with pytest.raises(SystemExit, match="1"):
        run(f"{_URL}?{urlencode(query)}", "--hosted", "--authorization-ref", "OPS-8")

    connect.assert_not_called()
    output = capsys.readouterr()
    assert diagnostic in output.err
    assert _URL_PASSWORD not in output.err
    assert "/no-such-file/synthetic-root" not in output.err


@pytest.mark.parametrize(
    ("variable", "value"),
    [
        ("PGHOSTADDR", "synthetic-override"),
        ("PGSERVICE", "synthetic-override"),
        ("PGLOADBALANCEHOSTS", "synthetic-override"),
        pytest.param("PGSERVICE", "", id="empty-service"),
    ],
)
def test_hosted_refuses_routing_environment(
    provisioning_cli, root_cert, capsys, monkeypatch, variable, value
):
    run, connect, _, _ = provisioning_cli
    monkeypatch.setenv(variable, value)
    query = urlencode({"sslmode": "verify-full", "sslrootcert": str(root_cert)})
    with pytest.raises(SystemExit, match="1"):
        run(f"{_URL}?{query}", "--hosted", "--authorization-ref", "OPS-8")

    connect.assert_not_called()
    output = capsys.readouterr()
    assert "Unset libpq connection override variables" in output.err
    assert "synthetic-override" not in output.err


@pytest.mark.parametrize(
    "component",
    ["operator", _URL_PASSWORD, _TARGET_HOST, "postgres?", "sslrootcert"],
    ids=["user", "password", "host", "database", "option"],
)
def test_hosted_refuses_encoded_nul_before_connecting(
    provisioning_cli, root_cert, capsys, component
):
    run, connect, provision, _ = provisioning_cli
    query = urlencode({"sslmode": "verify-full", "sslrootcert": str(root_cert)})
    value = quote_plus(str(root_cert)) if component == "sslrootcert" else component
    url = f"{_URL}?{query}".replace(value, f"{value[0]}%00{value[1:]}", 1)
    with pytest.raises(SystemExit, match="1") as exc:
        run(url, "--hosted", "--authorization-ref", "OPS-8")

    connect.assert_not_called()
    provision.assert_not_called()
    assert exc.value.__context__ is None
    output = capsys.readouterr()
    assert output.out == ""
    assert "refuses NUL bytes" in output.err
    for secret in (_URL_PASSWORD, _LOGIN_PASSWORD, _TARGET_HOST, url):
        assert secret not in output.err


def test_hosted_validates_target_and_confirms_success(provisioning_cli, root_cert, capsys):
    run, connect, provision, command = provisioning_cli
    conn = connect.return_value.__enter__.return_value
    conn.info.port = 5432
    conn.info.dbname = "postgres"
    conn.execute.return_value.fetchone.return_value = ("postgres",)
    query = urlencode({"sslmode": "verify-full", "sslrootcert": str(root_cert)})
    run(f"{_URL}?{query}", "--hosted", "--authorization-ref", "OPS-8")

    connect.assert_called_once_with(
        host=_TARGET_HOST,
        port=5432,
        dbname="postgres",
        user="operator",
        password=_URL_PASSWORD,
        connect_timeout=3,
        sslmode="verify-full",
        sslrootcert=str(root_cert),
        gssencmode="disable",
    )
    conn.execute.assert_called_once_with("SELECT current_database()")
    if command is provision_db_login:
        provision.assert_called_once_with(conn, "gv_api", _LOGIN_PASSWORD)
    else:
        provision.assert_called_once_with(conn)
    output = capsys.readouterr()
    assert output.err == ""
    assert len(output.out.splitlines()) == 1
    assert "OPS-8" in output.out
    for secret in (_URL_PASSWORD, _LOGIN_PASSWORD, _TARGET_HOST):
        assert secret not in output.out


def test_hosted_connection_failure_redacts_diagnostics(provisioning_cli, root_cert, capsys, caplog):
    run, connect, provision, _ = provisioning_cli
    query = urlencode({"sslmode": "verify-full", "sslrootcert": str(root_cert)})
    url = f"{_URL}?{query}"
    driver_log = logging.getLogger("psycopg")
    was_disabled = driver_log.disabled

    def connection_failure(**_kwargs):
        driver_log.warning("Connection failed for %s", url)
        raise psycopg.OperationalError(f"Connection failed for {url}")

    connect.side_effect = connection_failure
    with pytest.raises(SystemExit) as exc:
        run(url, "--hosted", "--authorization-ref", "OPS-8")

    assert exc.value.code == 1
    assert exc.value.__context__ is None
    assert driver_log.disabled == was_disabled
    provision.assert_not_called()
    output = capsys.readouterr()
    assert output.out == ""
    assert "provisioning failed" in output.err
    assert caplog.text == ""
    for secret in (_URL_PASSWORD, _LOGIN_PASSWORD, _TARGET_HOST):
        assert secret not in output.err
        assert secret not in str(exc.value)
