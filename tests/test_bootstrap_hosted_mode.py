"""Tests for hosted bootstrap mode refusals in scripts/_account_cli.py."""

from __future__ import annotations

import pytest

from scripts._account_cli import local_dependencies


def test_hosted_refuses_sqlite(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GV_ENV", "test")
    monkeypatch.setenv("GV_DATABASE_URL", "sqlite:///./var/test_hosted.db")
    with pytest.raises(ValueError, match="PostgreSQL"):
        local_dependencies(
            "app.integrations.supabase_auth_admin:from_settings",
            hosted=True,
            authorization_ref="AUTH-REF-1",
        )


@pytest.mark.parametrize("auth_ref", [None, "", "   "])
def test_hosted_refuses_missing_or_blank_authorization_ref(
    monkeypatch: pytest.MonkeyPatch, auth_ref: str | None
) -> None:
    monkeypatch.setenv("GV_ENV", "test")
    monkeypatch.setenv(
        "GV_DATABASE_URL",
        "postgresql+psycopg://user:pass@db.example.invalid:5432/grainvision?sslmode=verify-full",
    )
    with pytest.raises(ValueError, match="target validation failed"):
        local_dependencies(
            "app.integrations.supabase_auth_admin:from_settings",
            hosted=True,
            authorization_ref=auth_ref,
        )


def test_hosted_refuses_non_verify_full_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GV_ENV", "test")
    monkeypatch.setenv(
        "GV_DATABASE_URL",
        "postgresql+psycopg://user:pass@db.example.invalid:5432/grainvision?sslmode=require",
    )
    with pytest.raises(ValueError, match="target validation failed"):
        local_dependencies(
            "app.integrations.supabase_auth_admin:from_settings",
            hosted=True,
            authorization_ref="AUTH-REF-1",
        )


def test_hosted_refuses_fake_provider(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    cert = tmp_path / "ca.pem"
    cert.write_text("dummy-cert")
    monkeypatch.setenv("GV_ENV", "test")
    monkeypatch.setenv(
        "GV_DATABASE_URL",
        f"postgresql+psycopg://user:pass@db.example.invalid:5432/grainvision?sslmode=verify-full&sslrootcert={cert}",
    )
    monkeypatch.setenv("GV_AUTH_ISSUER", "https://example.supabase.co/auth/v1")
    with pytest.raises(ValueError, match="SupabaseAuthAdmin"):
        local_dependencies(
            "tests.test_bootstrap_hosted_mode:_fake_provider_factory",
            hosted=True,
            authorization_ref="AUTH-REF-1",
        )


def _fake_provider_factory():
    from app.integrations.fake_auth_admin import FakeAuthAdmin

    return FakeAuthAdmin(issuer="https://example.supabase.co/auth/v1")


def _fail_create_engine(*args, **kwargs):
    raise AssertionError("create_db_engine must not be called when preflight fails")


def test_hosted_refuses_extra_url_option(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    cert = tmp_path / "ca.pem"
    cert.write_text("dummy-cert")
    monkeypatch.setattr("scripts._account_cli.create_db_engine", _fail_create_engine)
    monkeypatch.setenv("GV_ENV", "test")
    monkeypatch.setenv(
        "GV_DATABASE_URL",
        f"postgresql+psycopg://user:pass@db.example.invalid:5432/grainvision?sslmode=verify-full&sslrootcert={cert}&application_name=bad",
    )
    with pytest.raises(ValueError, match="target validation failed"):
        local_dependencies(
            "app.integrations.supabase_auth_admin:from_settings",
            hosted=True,
            authorization_ref="AUTH-REF-1",
        )


@pytest.mark.parametrize("env_var", ["PGHOST", "PGSERVICE"])
def test_hosted_refuses_libpq_env_override(
    monkeypatch: pytest.MonkeyPatch, tmp_path, env_var: str
) -> None:
    cert = tmp_path / "ca.pem"
    cert.write_text("dummy-cert")
    monkeypatch.setattr("scripts._account_cli.create_db_engine", _fail_create_engine)
    monkeypatch.setenv("GV_ENV", "test")
    monkeypatch.setenv(env_var, "evil.example.invalid")
    monkeypatch.setenv(
        "GV_DATABASE_URL",
        f"postgresql+psycopg://user:pass@db.example.invalid:5432/grainvision?sslmode=verify-full&sslrootcert={cert}",
    )
    with pytest.raises(ValueError, match="target validation failed"):
        local_dependencies(
            "app.integrations.supabase_auth_admin:from_settings",
            hosted=True,
            authorization_ref="AUTH-REF-1",
        )


def test_hosted_refuses_missing_sslrootcert(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    missing = tmp_path / "nonexistent.pem"
    monkeypatch.setattr("scripts._account_cli.create_db_engine", _fail_create_engine)
    monkeypatch.setenv("GV_ENV", "test")
    monkeypatch.setenv(
        "GV_DATABASE_URL",
        f"postgresql+psycopg://user:pass@db.example.invalid:5432/grainvision?sslmode=verify-full&sslrootcert={missing}",
    )
    with pytest.raises(ValueError, match="target validation failed"):
        local_dependencies(
            "app.integrations.supabase_auth_admin:from_settings",
            hosted=True,
            authorization_ref="AUTH-REF-1",
        )


def test_hosted_refuses_nul_in_url(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    cert = tmp_path / "ca.pem"
    cert.write_text("dummy-cert")
    monkeypatch.setattr("scripts._account_cli.create_db_engine", _fail_create_engine)
    monkeypatch.setenv("GV_ENV", "test")
    monkeypatch.setenv(
        "GV_DATABASE_URL",
        f"postgresql+psycopg://user:pass@db.example.invalid:5432/grainvision%00?sslmode=verify-full&sslrootcert={cert}",
    )
    with pytest.raises(ValueError, match="target validation failed"):
        local_dependencies(
            "app.integrations.supabase_auth_admin:from_settings",
            hosted=True,
            authorization_ref="AUTH-REF-1",
        )


def _make_stub_engine(*, live_port: int, live_dbname: str, observed_disabled: list[bool]):
    class _LiveInfo:
        hostaddr = "203.0.113.10"
        port = live_port
        dbname = live_dbname

    class _DriverConn:
        info = _LiveInfo()

    class _RawConn:
        driver_connection = _DriverConn()

    class _ScalarResult:
        def scalar_one(self) -> str:
            return live_dbname

    class _Conn:
        connection = _RawConn()

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def execute(self, _stmt):
            return _ScalarResult()

    class _Engine:
        disposed = False

        def connect(self):
            import logging

            observed_disabled.append(logging.getLogger("psycopg").disabled)
            return _Conn()

        def dispose(self):
            self.disposed = True

    return _Engine()


def test_hosted_refuses_port_mismatch_and_silences_psycopg_logger(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    import logging

    from pydantic import SecretStr

    from app.integrations.supabase_auth_admin import SupabaseAuthAdmin

    cert = tmp_path / "ca.pem"
    cert.write_text("dummy-cert")
    observed_disabled: list[bool] = []
    stub_engine = _make_stub_engine(
        live_port=6543, live_dbname="grainvision", observed_disabled=observed_disabled
    )
    monkeypatch.setattr("scripts._account_cli.create_db_engine", lambda *a, **kw: stub_engine)
    monkeypatch.setattr(
        "app.integrations.supabase_auth_admin.from_settings",
        lambda: SupabaseAuthAdmin(
            supabase_url="https://example.supabase.co",
            secret_key=SecretStr("dummy-key"),
            timeout=5.0,
        ),
    )
    monkeypatch.setenv("GV_ENV", "test")
    monkeypatch.setenv("GV_AUTH_ISSUER", "https://example.supabase.co/auth/v1")
    monkeypatch.setenv(
        "GV_DATABASE_URL",
        f"postgresql+psycopg://user:pass@db.example.invalid:5432/grainvision?sslmode=verify-full&sslrootcert={cert}",
    )

    psycopg_logger = logging.getLogger("psycopg")
    previous_disabled = psycopg_logger.disabled
    psycopg_logger.disabled = False
    try:
        with pytest.raises(ValueError, match="not the configured local target"):
            local_dependencies(
                "app.integrations.supabase_auth_admin:from_settings",
                hosted=True,
                authorization_ref="AUTH-REF-1",
            )
        assert observed_disabled == [True]
        assert psycopg_logger.disabled is False
        assert stub_engine.disposed is True
    finally:
        psycopg_logger.disabled = previous_disabled


def test_hosted_accepts_matching_port_and_restores_psycopg_logger(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    import logging

    from pydantic import SecretStr

    from app.integrations.supabase_auth_admin import SupabaseAuthAdmin

    cert = tmp_path / "ca.pem"
    cert.write_text("dummy-cert")
    observed_disabled: list[bool] = []
    stub_engine = _make_stub_engine(
        live_port=5432, live_dbname="grainvision", observed_disabled=observed_disabled
    )
    monkeypatch.setattr("scripts._account_cli.create_db_engine", lambda *a, **kw: stub_engine)
    monkeypatch.setattr(
        "app.integrations.supabase_auth_admin.from_settings",
        lambda: SupabaseAuthAdmin(
            supabase_url="https://example.supabase.co",
            secret_key=SecretStr("dummy-key"),
            timeout=5.0,
        ),
    )
    monkeypatch.setenv("GV_ENV", "test")
    monkeypatch.setenv("GV_AUTH_ISSUER", "https://example.supabase.co/auth/v1")
    monkeypatch.setenv(
        "GV_DATABASE_URL",
        f"postgresql+psycopg://user:pass@db.example.invalid:5432/grainvision?sslmode=verify-full&sslrootcert={cert}",
    )

    psycopg_logger = logging.getLogger("psycopg")
    previous_disabled = psycopg_logger.disabled
    psycopg_logger.disabled = False
    try:
        uow_factory, provider, engine = local_dependencies(
            "app.integrations.supabase_auth_admin:from_settings",
            hosted=True,
            authorization_ref="AUTH-REF-1",
        )
        assert engine is stub_engine
        assert uow_factory is not None
        assert provider.issuer == "https://example.supabase.co/auth/v1"
        assert observed_disabled == [True]
        assert psycopg_logger.disabled is False
    finally:
        psycopg_logger.disabled = previous_disabled
