"""Tests for application factory, configuration validation, and secret safety."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.config import Settings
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


def test_settings_parses_comma_and_json_cors_origins() -> None:
    s_csv = Settings(
        _env_file=None,
        cors_allowed_origins="http://localhost:5173, http://127.0.0.1:5173",
    )
    assert s_csv.cors_allowed_origins == ["http://localhost:5173", "http://127.0.0.1:5173"]

    s_json = Settings(
        _env_file=None,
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
        database_url="postgresql+psycopg://gv_app:s3cure_r0tated_val@db.example.org:5432/gv",
        cors_allowed_origins=["https://grainvision.example.org"],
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
        resp = client.get("/v1/nonexistent")
        assert resp.status_code == 404
        assert "X-Request-ID" in resp.headers
        body = resp.json()
        assert body["error"] == "not_found"
        assert body["request_id"] == resp.headers["X-Request-ID"]
        assert isinstance(body["details"], dict)
