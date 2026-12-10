"""Tests for application factory, configuration validation, and secret safety."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.config import (
    Settings,
    SettingsValidationError,
    extract_safe_validation_diagnostics,
    format_settings_validation_error,
)
from app.main import create_app


def test_settings_default_starts_without_supabase(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "GV_SUPABASE_URL",
        "GV_SUPABASE_SECRET_KEY",
        "GV_AUTH_ISSUER",
        "GV_AUTH_JWKS_URL",
        "GV_DEVICE_SECRET_PEPPER",
    ):
        monkeypatch.delenv(key, raising=False)

    settings = Settings(_env_file=None, env="test")
    assert settings.env == "test"
    assert settings.supabase_url is None
    assert settings.supabase_secret_key is None
    assert settings.blob_backend == "local_fs"
    assert settings.max_upload_bytes == 52_428_800
    assert settings.max_image_pixels == 40_000_000
    assert settings.capture_qc_engine == "fixture"
    assert settings.capture_qc_max_concurrency == 2


def test_settings_parses_comma_and_json_cors_origins() -> None:
    s_csv = Settings(
        _env_file=None,
        env="test",
        cors_allowed_origins="http://localhost:5173, http://127.0.0.1:5173",
    )
    assert s_csv.cors_allowed_origins == ["http://localhost:5173", "http://127.0.0.1:5173"]

    s_json = Settings(
        _env_file=None,
        env="test",
        cors_allowed_origins='["https://dashboard.example.org"]',
    )
    assert s_json.cors_allowed_origins == ["https://dashboard.example.org"]


@pytest.mark.parametrize(
    "overrides",
    [
        {"debug": True},
        {"log_level": "DEBUG"},
        {"cors_allowed_origins": ["*"]},
        {"cors_allowed_origins": []},
        {"database_url": "sqlite:///./var/prod.db"},
        {"database_url": "postgresql+psycopg://gv_app:change-me@db.example.org:5432/gv"},
        {
            "database_url": (
                "postgresql+psycopg://gv_dev:gv_dev_local_only_not_for_prod@db.example.org:5432/gv"
            )
        },
    ],
)
def test_settings_refuses_unsafe_prod_configuration(overrides: dict[str, object]) -> None:
    base: dict[str, object] = {
        "env": "prod",
        "debug": False,
        "log_level": "INFO",
        "database_url": "postgresql+psycopg://gv_app:s3cure_r0tated_val@db.example.org:5432/gv",
        "cors_allowed_origins": ["https://grainvision.example.org"],
    }
    base.update(overrides)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **base)


def test_settings_accepts_valid_prod_configuration() -> None:
    settings = Settings(
        _env_file=None,
        env="prod",
        debug=False,
        log_level="INFO",
        capture_qc_engine="grainvision_core",
        database_url="postgresql+psycopg://gv_app:s3cure_r0tated_val@db.example.org:5432/gv",
        cors_allowed_origins=["https://grainvision.example.org"],
        supabase_url="https://project.supabase.co",
        auth_issuer="https://project.supabase.co/auth/v1",
        auth_jwks_url="https://project.supabase.co/auth/v1/.well-known/jwks.json",
    )
    assert settings.env == "prod"


def test_settings_secrets_never_appear_in_repr_or_str() -> None:
    secret_db_pw = "super_secret_db_pw_999"
    secret_supa = "super_secret_supabase_key_888"
    secret_pepper = "super_secret_device_pepper_777"

    settings = Settings(
        _env_file=None,
        env="test",
        database_url=f"postgresql+psycopg://gv_app:{secret_db_pw}@127.0.0.1:55432/gv",
        supabase_secret_key=secret_supa,
        device_secret_pepper=secret_pepper,
    )

    rendered = f"{settings!r}\n{settings!s}"
    assert secret_db_pw not in rendered
    assert secret_supa not in rendered
    assert secret_pepper not in rendered


def test_app_factory_error_envelope_and_request_id(tmp_path) -> None:
    settings = Settings(
        _env_file=None,
        env="test",
        database_url=f"sqlite:///{tmp_path / 'app_factory.db'}",
    )
    app = create_app(settings)
    with TestClient(app) as client:
        resp = client.get("/v1/nonexistent", headers={"X-Request-ID": "req_client_supplied"})
        assert resp.status_code == 404
        assert "X-Request-ID" in resp.headers
        body = resp.json()
        assert body["error"] == "not_found"
        assert body["request_id"] == resp.headers["X-Request-ID"]
        assert body["request_id"] != "req_client_supplied"
        assert re.fullmatch(r"req_[0-9a-f]{32}", body["request_id"])
        assert isinstance(body["details"], dict)


def test_settings_validation_diagnostics_never_leak_secret_values(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify startup stderr, str(exc), and structured diagnostics omit input values (GV-A04)."""
    synthetic_secret = "synth_" + "secret_val_" + "9f8e7d6c5b4a"
    bad_db_url = f"mysql://gv_app:{synthetic_secret}@127.0.0.1:3306/gv"

    # 1. Direct Settings ValidationError: str(exc) and structured diagnostics omit secret.
    with pytest.raises(ValidationError) as exc_info:
        Settings(
            _env_file=None,
            env="invalid_env_mode",
            database_url=bad_db_url,
            supabase_secret_key=synthetic_secret,
        )

    assert synthetic_secret not in str(exc_info.value)
    diagnostics = extract_safe_validation_diagnostics(exc_info.value)
    assert diagnostics
    assert all(set(item.keys()) == {"field", "type"} for item in diagnostics)
    assert synthetic_secret not in json.dumps(diagnostics)
    formatted = format_settings_validation_error(exc_info.value)
    assert "env" in formatted
    assert synthetic_secret not in formatted

    # 2. Startup create_app() raises sanitized SettingsValidationError.
    monkeypatch.setenv("GV_ENV", "prod")
    monkeypatch.setenv("GV_DEBUG", "true")
    monkeypatch.setenv("GV_DATABASE_URL", bad_db_url)
    monkeypatch.setenv("GV_SUPABASE_SECRET_KEY", synthetic_secret)
    with pytest.raises(SettingsValidationError) as startup_exc:
        create_app()

    assert synthetic_secret not in str(startup_exc.value)
    assert synthetic_secret not in json.dumps(startup_exc.value.diagnostics)
    assert all(set(item.keys()) == {"field", "type"} for item in startup_exc.value.diagnostics)

    # 3. Formatted startup stderr in a fresh subprocess omits the synthetic secret.
    sub_env = os.environ.copy()
    sub_env["GV_ENV"] = "prod"
    sub_env["GV_DEBUG"] = "true"
    sub_env["GV_DATABASE_URL"] = bad_db_url
    sub_env["GV_SUPABASE_SECRET_KEY"] = synthetic_secret
    proc = subprocess.run(
        [sys.executable, "-c", "from app.main import create_app; create_app()"],
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    assert "SettingsValidationError" in proc.stderr
    assert "Invalid GrainVision settings:" in proc.stderr
    assert synthetic_secret not in proc.stderr
    assert synthetic_secret not in proc.stdout


def test_auth_admin_backend_defaults_to_fake() -> None:
    settings = Settings(_env_file=None, env="test")
    assert settings.auth_admin_backend == "fake"
    assert settings.auth_admin_timeout_seconds == 5.0


def test_auth_admin_backend_supabase_valid() -> None:
    settings = Settings(
        _env_file=None,
        env="test",
        auth_admin_backend="supabase",
        supabase_url="https://example.supabase.co",
        auth_issuer="https://example.supabase.co/auth/v1",
        supabase_secret_key="sb_secret_" + "valid_test_key",
    )
    assert settings.auth_admin_backend == "supabase"


@pytest.mark.parametrize(
    "overrides",
    [
        {"supabase_url": None},
        {"supabase_url": "http://example.supabase.co"},
        {"supabase_url": "https://example.supabase.co/"},
        {"supabase_url": "https://example.supabase.co/extra"},
        {"supabase_url": "https://example.supabase.co?x=1"},
        {"auth_issuer": "https://other.supabase.co/auth/v1"},
        {"supabase_secret_key": None},
        {"supabase_secret_key": "legacy_service_role_secret_value"},
    ],
)
def test_auth_admin_backend_supabase_refusals(overrides: dict[str, object]) -> None:
    base: dict[str, object] = {
        "_env_file": None,
        "env": "test",
        "auth_admin_backend": "supabase",
        "supabase_url": "https://example.supabase.co",
        "auth_issuer": "https://example.supabase.co/auth/v1",
        "supabase_secret_key": "sb_secret_" + "valid_test_key",
    }
    base.update(overrides)
    with pytest.raises(ValidationError) as exc_info:
        Settings(**base)  # type: ignore[arg-type]
    assert "legacy_service_role_secret_value" not in str(exc_info.value)
    assert ("sb_secret_" + "valid_test_key") not in str(exc_info.value)
