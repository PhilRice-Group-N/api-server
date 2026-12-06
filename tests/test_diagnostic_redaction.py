"""Regression tests for startup, engine, Alembic, and HTTP 422 diagnostic redaction (#3)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import traceback
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import quote

import pytest
from fastapi import Header
from fastapi.testclient import TestClient
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from app.config import (
    Settings,
    extract_safe_validation_diagnostics,
    format_settings_validation_error,
)
from app.db.engine import DatabaseUrlError, create_db_engine, parse_database_url
from app.main import create_app

REPO_ROOT = Path(__file__).resolve().parents[1]

# Assembled at runtime so repository hygiene scanners never match a literal token.
SYNTH_TOKEN = "synth_" + "GvA04_" + "7c1e9b"
PG_SCHEME = "postgresql+psycopg"

_BLOCK_POSTGRES_CONNECTIONS = """
import sys

import psycopg

def refuse_connection(*args, **kwargs):
    raise AssertionError("unexpected database connection attempt")

def audit(event, args):
    if event in ("socket.connect", "socket.getaddrinfo"):
        refuse_connection()

psycopg.Connection._connect_gen = refuse_connection
sys.addaudithook(audit)
"""

MALFORMED_SUPPORTED_URLS: tuple[str, ...] = (
    f"{PG_SCHEME}://gv:pre@x:{SYNTH_TOKEN}@127.0.0.1:5432/gv",
    f"{PG_SCHEME}://gv@127.0.0.1:{SYNTH_TOKEN}/gv",
    f"{PG_SCHEME}://gv:x@[{SYNTH_TOKEN}/gv",
    f"{PG_SCHEME}://gv:x@[{SYNTH_TOKEN}]:5432/gv",
    f"{PG_SCHEME}://gv:x@[::1]{SYNTH_TOKEN}:5432/gv",
    f"{PG_SCHEME}://gv:p@{SYNTH_TOKEN}@127.0.0.1/gv",
    f"{PG_SCHEME}:gv:{SYNTH_TOKEN}@h/gv",
    f"{PG_SCHEME}://gv:{SYNTH_TOKEN}@127.0.0.1:99999999999/gv",
    f"sqlite:{SYNTH_TOKEN}",
    f"sqlite://{SYNTH_TOKEN}/x.db",
)


class _TagAlpha(BaseModel):
    kind: Literal["alpha"]


class _TagBeta(BaseModel):
    kind: Literal["beta"]


class _R7Payload(BaseModel):
    email: str
    count: int
    mode_check: str = "ok"
    variant: Annotated[_TagAlpha | _TagBeta, Field(discriminator="kind")] = _TagAlpha(kind="alpha")

    @field_validator("email")
    @classmethod
    def _validate_email(cls, value: str) -> str:
        if "@" not in value:
            raise ValueError("email must contain @")
        return value

    @model_validator(mode="after")
    def _validate_mode(self) -> _R7Payload:
        if self.mode_check != "ok":
            raise ValueError("mode_check is not permitted")
        return self


class _R8Body(BaseModel):
    token_holder: str


class _StrictEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")
    count: int


class _StrictPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    entries: list[_StrictEntry]


def _assert_no_token_leak(text: str) -> None:
    assert SYNTH_TOKEN not in text
    assert SYNTH_TOKEN.lower() not in text.lower()


@pytest.mark.parametrize("bad_url", MALFORMED_SUPPORTED_URLS)
def test_r1_parse_database_url_rejects_malformed_urls_without_leak(bad_url: str) -> None:
    """R1: parse_database_url rejects malformed supported-scheme URLs with no leak or chaining."""
    with pytest.raises(DatabaseUrlError) as exc_info:
        parse_database_url(bad_url)

    exc = exc_info.value
    _assert_no_token_leak(str(exc))
    _assert_no_token_leak(repr(exc))
    _assert_no_token_leak("".join(traceback.format_exception(exc)))
    assert exc.__context__ is None
    assert exc.__cause__ is None


def test_r1_parse_database_url_rejects_unsupported_driver_without_leak() -> None:
    """R1b: Unsupported drivers fail through DatabaseUrlError without echoing credentials."""
    with pytest.raises(DatabaseUrlError) as exc_info:
        parse_database_url(f"mysql://gv:{SYNTH_TOKEN}@127.0.0.1:3306/gv")

    exc = exc_info.value
    _assert_no_token_leak(str(exc))
    _assert_no_token_leak("".join(traceback.format_exception(exc)))
    assert exc.__context__ is None
    assert exc.__cause__ is None


@pytest.mark.parametrize("url_index", range(len(MALFORMED_SUPPORTED_URLS) + 1))
def test_r2_create_db_engine_rejects_malformed_urls_and_options_without_leak(
    url_index: int,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R2: create_db_engine rejects malformed URLs and invalid SQLite options safely."""
    monkeypatch.chdir(tmp_path)
    if url_index < len(MALFORMED_SUPPORTED_URLS):
        bad_url = MALFORMED_SUPPORTED_URLS[url_index]
    else:
        bad_url = f"sqlite:///{tmp_path / 'x.db'}?check_same_thread={SYNTH_TOKEN}"

    engine = None
    try:
        with pytest.raises(DatabaseUrlError) as exc_info:
            engine = create_db_engine(bad_url)
    finally:
        if engine is not None:
            engine.dispose()

    exc = exc_info.value
    _assert_no_token_leak(str(exc))
    _assert_no_token_leak(repr(exc))
    _assert_no_token_leak("".join(traceback.format_exception(exc)))
    assert exc.__context__ is None
    assert exc.__cause__ is None
    assert not (REPO_ROOT / "x.db").exists()


@pytest.mark.parametrize("field_name", ["database_url", "database_migration_url"])
@pytest.mark.parametrize("bad_url", MALFORMED_SUPPORTED_URLS)
def test_r3_settings_rejects_malformed_database_urls_without_leak(
    field_name: str,
    bad_url: str,
) -> None:
    """R3: Settings rejects malformed supported-scheme URLs on both DB URL fields."""
    kwargs: dict[str, object] = {
        "env": "test",
        "database_url": "sqlite:///:memory:",
    }
    kwargs[field_name] = bad_url

    with pytest.raises(ValidationError) as exc_info:
        Settings(_env_file=None, **kwargs)

    exc = exc_info.value
    diagnostics = extract_safe_validation_diagnostics(exc)
    assert diagnostics
    assert all(set(item.keys()) == {"field", "type"} for item in diagnostics)
    assert any(item["field"] == field_name for item in diagnostics)

    _assert_no_token_leak(str(exc))
    _assert_no_token_leak(json.dumps(diagnostics))
    _assert_no_token_leak(format_settings_validation_error(exc))
    _assert_no_token_leak(json.dumps(exc.errors(include_input=False), default=str))


def test_r4_startup_stderr_omits_secret_on_malformed_database_url(tmp_path: Path) -> None:
    """R4: Subprocess create_app() fails via SettingsValidationError with clean stderr."""
    sub_env = os.environ.copy()
    sub_env["PYTHONPATH"] = str(REPO_ROOT)
    sub_env["GV_ENV"] = "test"
    sub_env["GV_DATABASE_URL"] = f"{PG_SCHEME}://gv:pre@x:{SYNTH_TOKEN}@127.0.0.1:1/gv"
    sub_env.pop("GV_DATABASE_MIGRATION_URL", None)

    proc = subprocess.run(
        [sys.executable, "-c", "from app.main import create_app; create_app()"],
        cwd=tmp_path,
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert proc.returncode != 0
    _assert_no_token_leak(proc.stdout)
    _assert_no_token_leak(proc.stderr)
    assert "SettingsValidationError" in proc.stderr
    assert "database_url" in proc.stderr
    assert "During handling of the above exception" not in proc.stderr


def test_r5_direct_engine_stderr_omits_secret_and_exception_chain(tmp_path: Path) -> None:
    """R5: Direct create_db_engine() failure emits DatabaseUrlError without chained context."""
    sub_env = os.environ.copy()
    sub_env["PYTHONPATH"] = str(REPO_ROOT)
    sub_env["GV_DATABASE_URL"] = f"{PG_SCHEME}://gv:pre@x:{SYNTH_TOKEN}@127.0.0.1:1/gv"

    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            "import os; from app.db.engine import create_db_engine; "
            "create_db_engine(os.environ['GV_DATABASE_URL'])",
        ],
        cwd=tmp_path,
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert proc.returncode != 0
    _assert_no_token_leak(proc.stdout)
    _assert_no_token_leak(proc.stderr)
    assert "DatabaseUrlError" in proc.stderr
    assert "During handling of the above exception" not in proc.stderr
    assert "The above exception was the direct cause" not in proc.stderr


@pytest.mark.parametrize(
    "alembic_args",
    [
        ["current"],
        ["upgrade", "head", "--sql"],
    ],
)
@pytest.mark.parametrize(
    "bad_url",
    [
        f"{PG_SCHEME}://gv:pre@x:{SYNTH_TOKEN}@127.0.0.1:1/gv",
        f"sqlite://{SYNTH_TOKEN}/x.db",
    ],
)
def test_r6_alembic_cli_omits_secret_in_online_and_offline_modes(
    alembic_args: list[str],
    bad_url: str,
) -> None:
    """R6: Alembic CLI online and offline modes reject malformed URLs without leaking."""
    sub_env = os.environ.copy()
    sub_env["PYTHONPATH"] = str(REPO_ROOT)
    sub_env["GV_DATABASE_URL"] = bad_url
    sub_env.pop("GV_DATABASE_MIGRATION_URL", None)

    proc = subprocess.run(
        [sys.executable, "-m", "alembic", "-c", str(REPO_ROOT / "alembic.ini"), *alembic_args],
        cwd=REPO_ROOT,
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert proc.returncode != 0
    _assert_no_token_leak(proc.stdout)
    _assert_no_token_leak(proc.stderr)
    assert "DatabaseUrlError" in proc.stderr
    assert "During handling of the above exception" not in proc.stderr


@pytest.mark.parametrize("operation", ["current", "offline", "engine"])
@pytest.mark.parametrize(
    "query",
    [
        pytest.param(f"{SYNTH_TOKEN}=1", id="unknown-option"),
        pytest.param(f"sslmode={SYNTH_TOKEN}", id="sslmode"),
        pytest.param(f"gssencmode={SYNTH_TOKEN}", id="gssencmode"),
        pytest.param(f"target_session_attrs={SYNTH_TOKEN}", id="target-session-attrs"),
        pytest.param(f"channel_binding={SYNTH_TOKEN}", id="channel-binding"),
        pytest.param(f"sslnegotiation={SYNTH_TOKEN}", id="ssl-negotiation"),
        pytest.param(f"sslcertmode={SYNTH_TOKEN}", id="ssl-cert-mode"),
        pytest.param(f"load_balance_hosts={SYNTH_TOKEN}", id="load-balance-hosts"),
        pytest.param(f"conninfo=sslmode%3D{SYNTH_TOKEN}", id="embedded-conninfo"),
    ],
)
def test_invalid_postgres_option_is_rejected_before_connection(operation: str, query: str) -> None:
    """The migration URL takes precedence and its invalid option never reaches stderr."""
    probe = (
        _BLOCK_POSTGRES_CONNECTIONS
        + """
import os

from alembic.config import main
from app.db.engine import DatabaseUrlError, create_db_engine

if sys.argv[1] == "engine":
    try:
        create_db_engine(os.environ["GV_DATABASE_MIGRATION_URL"])
    except DatabaseUrlError as exc:
        assert exc.__context__ is None and exc.__cause__ is None
        assert os.environ["REDACTION_MARKER"].lower() not in repr(exc).lower()
        raise
else:
    main()
"""
    )
    args = {
        "current": ["-c", "alembic.ini", "current"],
        "offline": ["-c", "alembic.ini", "upgrade", "head", "--sql"],
        "engine": ["engine"],
    }
    sub_env = os.environ | {
        "GV_DATABASE_URL": "sqlite:///:memory:",
        "GV_DATABASE_MIGRATION_URL": f"{PG_SCHEME}://gv:p@127.0.0.1:1/gv?{query}",
        "REDACTION_MARKER": SYNTH_TOKEN,
    }
    proc = subprocess.run(
        [sys.executable, "-c", probe, *args[operation]],
        cwd=REPO_ROOT,
        env=sub_env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )

    assert proc.returncode != 0
    _assert_no_token_leak(proc.stdout + proc.stderr)
    assert "DatabaseUrlError: database URL options are invalid" in proc.stderr
    assert "unexpected database connection attempt" not in proc.stderr
    assert "During handling of the above exception" not in proc.stderr
    assert "The above exception was the direct cause" not in proc.stderr


@pytest.mark.parametrize("offline", [False, True], ids=["online", "offline"])
def test_libpq_only_option_error_has_safe_migration_diagnostics(
    offline: bool, tmp_path: Path
) -> None:
    # Only this empty temporary socket directory can be targeted if libpq tries to connect.
    sub_env = {key: value for key, value in os.environ.items() if not key.startswith("PG")}
    sub_env.update(
        GV_DATABASE_URL="sqlite:///:memory:",
        GV_DATABASE_MIGRATION_URL=(
            f"{PG_SCHEME}://gv:p@/gv?host={quote(str(tmp_path), safe='')}"
            f"&require_auth={SYNTH_TOKEN}"
        ),
    )
    if offline:
        probe = _BLOCK_POSTGRES_CONNECTIONS + "\nfrom alembic.config import main\nmain()\n"
        args = ["-c", probe, "-c", "alembic.ini", "upgrade", "head", "--sql"]
    else:
        args = ["-m", "alembic", "-c", "alembic.ini", "current"]
    proc = subprocess.run(
        [sys.executable, *args],
        cwd=REPO_ROOT,
        env=sub_env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )

    _assert_no_token_leak(proc.stdout + proc.stderr)
    if offline:
        assert proc.returncode == 0
        assert "BEGIN;" in proc.stdout  # PostgreSQL SQL, proving migration URL precedence
    else:
        assert proc.returncode != 0
        assert "Could not connect to PostgreSQL for migrations." in proc.stderr
        assert "During handling of the above exception" not in proc.stderr
        assert "The above exception was the direct cause" not in proc.stderr
        assert "psycopg.OperationalError" not in proc.stderr


@pytest.mark.parametrize(
    ("case_name", "expected_loc_prefix"),
    [
        ("body_int", ["body", "count"]),
        ("field_value_error", ["body", "email"]),
        ("model_value_error", ["body"]),
        ("union_discriminator", ["body", "variant"]),
        ("query_int", ["query", "limit"]),
        ("header_int", ["header", "x-test-seq"]),
        ("missing_required", ["body"]),
    ],
)
def test_r7_http_422_redacts_inputs_and_serializes_custom_validators(
    case_name: str,
    expected_loc_prefix: list[str],
    tmp_path: Path,
) -> None:
    """R7: Structured HTTP 422 omits input/ctx/url, keeps envelope, and handles ValueError."""
    settings = Settings(
        _env_file=None,
        env="test",
        database_url=f"sqlite:///{tmp_path / 'r7_app.db'}",
    )
    app = create_app(settings)

    @app.post("/_test/validate")
    def _validate_endpoint(
        payload: _R7Payload,
        limit: int = 10,
        x_test_seq: Annotated[int, Header()] = 1,
    ) -> dict[str, bool]:
        return {"ok": bool(payload and limit and x_test_seq)}

    req_id = f"req_r7_{case_name}"
    with TestClient(app, raise_server_exceptions=False) as client:
        if case_name == "body_int":
            resp = client.post(
                "/_test/validate",
                json={"email": "u@example.org", "count": SYNTH_TOKEN},
                headers={"X-Request-ID": req_id},
            )
        elif case_name == "field_value_error":
            resp = client.post(
                "/_test/validate",
                json={"email": SYNTH_TOKEN, "count": 1},
                headers={"X-Request-ID": req_id},
            )
        elif case_name == "model_value_error":
            resp = client.post(
                "/_test/validate",
                json={"email": "u@example.org", "count": 1, "mode_check": SYNTH_TOKEN},
                headers={"X-Request-ID": req_id},
            )
        elif case_name == "union_discriminator":
            resp = client.post(
                "/_test/validate",
                json={
                    "email": "u@example.org",
                    "count": 1,
                    "variant": {"kind": SYNTH_TOKEN},
                },
                headers={"X-Request-ID": req_id},
            )
        elif case_name == "query_int":
            resp = client.post(
                "/_test/validate",
                params={"limit": SYNTH_TOKEN},
                json={"email": "u@example.org", "count": 1},
                headers={"X-Request-ID": req_id},
            )
        elif case_name == "header_int":
            resp = client.post(
                "/_test/validate",
                json={"email": "u@example.org", "count": 1},
                headers={"X-Test-Seq": SYNTH_TOKEN, "X-Request-ID": req_id},
            )
        else:
            resp = client.post(
                "/_test/validate",
                json={},
                headers={"X-Request-ID": req_id},
            )

    assert resp.status_code == 422, f"{case_name} returned {resp.status_code}: {resp.text}"
    _assert_no_token_leak(resp.text)

    body = resp.json()
    assert set(body.keys()) == {"error", "message", "request_id", "details"}
    assert body["error"] == "validation_error"
    assert body["message"] == "Request validation failed."
    assert body["request_id"] == resp.headers["X-Request-ID"]
    assert body["request_id"] != req_id
    assert set(body["details"].keys()) == {"errors"}
    errors = body["details"]["errors"]
    assert isinstance(errors, list) and len(errors) >= 1
    for item in errors:
        assert set(item.keys()) == {"type", "loc", "msg"}
    assert any(item["loc"][: len(expected_loc_prefix)] == expected_loc_prefix for item in errors)


def test_r8_http_422_malformed_json_omits_secret_and_ctx(tmp_path: Path) -> None:
    """R8: Malformed JSON body returns 422 json_invalid with no ctx, input, or secret leak."""
    settings = Settings(
        _env_file=None,
        env="test",
        database_url=f"sqlite:///{tmp_path / 'r8_app.db'}",
    )
    app = create_app(settings)

    @app.post("/_test/json")
    def _json_endpoint(body: _R8Body) -> dict[str, str]:
        return {"v": body.token_holder}

    raw_invalid_json = b'{"token_holder": "' + SYNTH_TOKEN.encode("utf-8") + b'",'
    with TestClient(app, raise_server_exceptions=False) as client:
        resp = client.post(
            "/_test/json",
            content=raw_invalid_json,
            headers={"Content-Type": "application/json", "X-Request-ID": "req_r8_json"},
        )

    assert resp.status_code == 422
    _assert_no_token_leak(resp.text)
    body = resp.json()
    assert set(body.keys()) == {"error", "message", "request_id", "details"}
    assert body["error"] == "validation_error"
    assert body["request_id"] == resp.headers["X-Request-ID"]
    assert body["request_id"] != "req_r8_json"
    errors = body["details"]["errors"]
    assert len(errors) == 1
    assert set(errors[0].keys()) == {"type", "loc", "msg"}
    assert errors[0]["type"] == "json_invalid"


def test_strict_models_omit_unknown_property_names_at_each_level() -> None:
    app = create_app(Settings(_env_file=None, env="test", database_url="sqlite:///:memory:"))

    @app.post("/_test/strict")
    def validate(payload: _StrictPayload) -> None:
        pass

    with TestClient(app, raise_server_exceptions=False) as client:
        resp = client.post(
            "/_test/strict",
            json={"entries": [{"count": "invalid", SYNTH_TOKEN: True}], SYNTH_TOKEN: True},
            headers={"X-Request-ID": "req_strict"},
        )

    assert resp.status_code == 422
    _assert_no_token_leak(resp.text)
    body = resp.json()
    assert set(body) == {"error", "message", "request_id", "details"}
    assert body["error"] == "validation_error"
    assert body["message"] == "Request validation failed."
    assert body["request_id"] == resp.headers["X-Request-ID"]
    assert body["request_id"] != "req_strict"
    assert set(body["details"]) == {"errors"}
    errors = body["details"]["errors"]
    assert all(set(item) == {"type", "loc", "msg"} for item in errors)
    assert {(item["type"], tuple(item["loc"])) for item in errors} == {
        ("extra_forbidden", ("body",)),
        ("extra_forbidden", ("body", "entries", 0)),
        ("int_parsing", ("body", "entries", 0, "count")),
    }


def test_r9_valid_sqlite_and_postgresql_urls_remain_accepted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R9: Valid SQLite and PostgreSQL URLs (including percent-encoded & IPv6) remain accepted."""
    monkeypatch.chdir(tmp_path)
    valid_urls = (
        "sqlite:///./var/grainvision_dev.db",
        "sqlite://",
        "sqlite:///:memory:",
        f"sqlite:///{tmp_path / 'abs_valid.db'}",
        f"{PG_SCHEME}://gv_app:p%40ss%3Aw0rd@db.example.org:5432/gv?sslmode=require",
        (
            f"{PG_SCHEME}://gv_app.projref:p%40ss%3Aw0rd"
            "@aws-0-ap-southeast-1.pooler.supabase.com:5432/postgres?sslmode=require"
        ),
        f"{PG_SCHEME}://u:x@[::1]:5432/gv",
        (
            f"{PG_SCHEME}://gv_app:p%40ss%3Aw0rd@/gv?host=primary.example.org:5432"
            "&host=replica.example.org:5433&target_session_attrs=read-write&application_name=gv"
            "&load_balance_hosts=random&channel_binding=prefer"
        ),
        (
            f"{PG_SCHEME}://gv_app:p%40ss%3Aw0rd@db.example.org:5432/gv"
            "?sslmode=verify-full&sslrootcert=system&sslnegotiation=direct"
            "&gssencmode=disable&sslcertmode=allow"
        ),
        f"{PG_SCHEME}://gv_dev:gv_dev_local_only_not_for_prod@127.0.0.1:55432/postgres",
    )

    for valid_url in valid_urls:
        parsed = parse_database_url(valid_url)
        assert parsed.drivername in {"sqlite", "postgresql+psycopg"}
        settings = Settings(_env_file=None, env="test", database_url=valid_url)
        assert settings.database_url.get_secret_value() == valid_url
        engine = create_db_engine(valid_url)
        try:
            assert engine is not None
        finally:
            engine.dispose()
