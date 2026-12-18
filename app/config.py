"""Application settings loaded and validated from GV_* environment variables."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID

from pydantic import (
    AliasChoices,
    BaseModel,
    Field,
    SecretStr,
    ValidationError,
    field_validator,
    model_validator,
)
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from app.db.engine import DatabaseUrlError, parse_database_url

_UNSAFE_PROD_CREDENTIAL_MARKERS = (
    "change-me",
    "<project-ref>",
    "gv_dev_local_only",
)


class EdgeRunQualification(BaseModel):
    device_id: UUID
    runtime: str
    ai_core_version: str
    model_artifact_id: UUID
    model_artifact_identity_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class Settings(BaseSettings):
    """Validated runtime configuration for GrainVision api-server (WG-1)."""

    model_config = SettingsConfigDict(
        env_prefix="GV_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        hide_input_in_errors=True,
    )

    # Core runtime settings (WG-1 active)
    env: Literal["dev", "test", "prod"] = "dev"
    debug: bool = False
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    database_url: SecretStr = SecretStr("sqlite:///./var/grainvision_dev.db")
    database_migration_url: SecretStr | None = None

    blob_backend: Literal["local_fs"] = "local_fs"
    blob_root: Path = Path("./var/blobs")
    artifact_root: Path = Path("./var/artifacts")

    max_upload_bytes: int = Field(default=52_428_800, ge=1)
    max_image_pixels: int = Field(default=40_000_000, ge=1)
    capture_qc_engine: Literal["fixture", "grainvision_core"] = "fixture"
    capture_qc_max_concurrency: int = Field(default=2, ge=1)
    evaluation_protocol_version: str | None = None

    lease_ttl_seconds: int = Field(default=120, gt=0)
    heartbeat_seconds: int = Field(default=40, gt=0)
    poll_seconds: int = Field(default=2, gt=0)
    max_attempts: int = Field(default=3, gt=0)
    retry_backoff_base_seconds: int = Field(
        default=10,
        gt=0,
        validation_alias=AliasChoices("GV_RETRY_BACKOFF_SECONDS", "retry_backoff_base_seconds"),
    )

    cors_allowed_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["http://localhost:5173"]
    )

    # Supabase Auth issuer and JWKS binding for human-token verification.
    supabase_url: str | None = None
    supabase_secret_key: SecretStr | None = None
    supabase_storage_bucket: str = "gv-assets"
    auth_issuer: str | None = None
    auth_jwks_url: str | None = None
    auth_public_key: SecretStr | None = None
    auth_audience: str = "authenticated"
    auth_allowed_algorithms: list[Literal["ES256", "RS256"]] = ["ES256", "RS256"]
    auth_admin_backend: Literal["fake", "supabase"] = "fake"
    auth_admin_timeout_seconds: float = Field(default=5.0, gt=0, le=30)
    auth_jwks_cache_ttl_seconds: int = Field(default=600, ge=1)
    auth_jwks_stale_grace_seconds: int = Field(default=1800, ge=0, le=1800)
    auth_jwks_refresh_interval_seconds: int = Field(default=60, ge=1)
    auth_clock_skew_seconds: int = Field(default=30, ge=0, le=60)
    sole_admin_auth_user_id: UUID | None = None
    device_secret_pepper: SecretStr | None = None
    edge_run_qualifications: list[EdgeRunQualification] = Field(default_factory=list)

    @field_validator(
        "database_migration_url",
        "supabase_url",
        "supabase_secret_key",
        "auth_issuer",
        "auth_jwks_url",
        "auth_public_key",
        "sole_admin_auth_user_id",
        "device_secret_pepper",
        mode="before",
    )
    @classmethod
    def _empty_str_to_none(cls, value: object) -> object:
        if isinstance(value, str) and value.strip() == "":
            return None
        return value

    @field_validator("cors_allowed_origins", mode="before")
    @classmethod
    def _parse_cors_origins(cls, value: object) -> list[str]:
        if isinstance(value, list):
            return [str(item).strip() for item in value if str(item).strip()]
        if isinstance(value, str):
            raw = value.strip()
            if not raw:
                return []
            if raw.startswith("["):
                parsed = json.loads(raw)
                if not isinstance(parsed, list):
                    raise ValueError("GV_CORS_ALLOWED_ORIGINS JSON value must be a list")
                return [str(item).strip() for item in parsed if str(item).strip()]
            return [origin.strip() for origin in raw.split(",") if origin.strip()]
        raise ValueError("GV_CORS_ALLOWED_ORIGINS must be a list or comma-separated string")

    @field_validator("auth_allowed_algorithms")
    @classmethod
    def _validate_auth_algorithms(cls, value: list[str]) -> list[str]:
        if not value or len(value) != len(set(value)):
            raise ValueError("GV_AUTH_ALLOWED_ALGORITHMS must be a non-empty unique list")
        return value

    @field_validator("database_url", mode="after")
    @classmethod
    def _validate_database_url(cls, value: SecretStr) -> SecretStr:
        _validate_db_url_scheme(value.get_secret_value(), "GV_DATABASE_URL")
        return value

    @field_validator("database_migration_url", mode="after")
    @classmethod
    def _validate_database_migration_url(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None:
            _validate_db_url_scheme(value.get_secret_value(), "GV_DATABASE_MIGRATION_URL")
        return value

    @model_validator(mode="after")
    def _validate_runtime_safety(self) -> Settings:
        if self.heartbeat_seconds * 3 > self.lease_ttl_seconds:
            raise ValueError("heartbeat_seconds * 3 must not exceed lease_ttl_seconds")
        db_url = self.database_url.get_secret_value()

        local_auth_disabled = (
            self.env == "dev"
            and self.auth_issuer is None
            and self.auth_jwks_url is None
            and self.auth_public_key is None
        )
        if self.env != "test" and not local_auth_disabled:
            expected_issuer = f"{self.supabase_url}/auth/v1" if self.supabase_url else None
            if (
                not self.supabase_url
                or not self.auth_issuer
                or self.auth_issuer != expected_issuer
                or not self.auth_issuer.startswith("https://")
                or self.auth_jwks_url != f"{self.auth_issuer}/.well-known/jwks.json"
                or self.auth_audience != "authenticated"
            ):
                raise ValueError(
                    "Unsafe auth configuration: issuer, JWKS URL and audience mismatch"
                )

        if self.auth_admin_backend == "supabase":
            from urllib.parse import urlsplit

            parsed_url = urlsplit(self.supabase_url) if self.supabase_url else None
            if (
                not self.supabase_url
                or self.supabase_url.endswith("/")
                or parsed_url is None
                or parsed_url.scheme != "https"
                or not parsed_url.netloc
                or parsed_url.path != ""
                or parsed_url.query != ""
                or parsed_url.fragment != ""
            ):
                raise ValueError(
                    "Unsafe auth_admin_backend='supabase' configuration: invalid supabase_url"
                )
            if self.auth_issuer != f"{self.supabase_url}/auth/v1":
                raise ValueError(
                    "Unsafe auth_admin_backend='supabase' configuration: "
                    "auth_issuer must match supabase_url"
                )
            if (
                self.supabase_secret_key is None
                or not self.supabase_secret_key.get_secret_value().startswith("sb_secret_")
            ):
                raise ValueError(
                    "Unsafe auth_admin_backend='supabase' configuration: "
                    "invalid supabase_secret_key"
                )

        if self.env == "prod":
            if self.capture_qc_engine == "fixture":
                raise ValueError("Unsafe prod configuration: genuine Capture QC is required")
            if self.debug or self.log_level == "DEBUG":
                raise ValueError(
                    "Unsafe prod configuration: debug mode and DEBUG logs are forbidden"
                )
            if not self.cors_allowed_origins or "*" in self.cors_allowed_origins:
                raise ValueError(
                    "Unsafe prod configuration: GV_CORS_ALLOWED_ORIGINS must be an "
                    "explicit non-wildcard list"
                )
            if db_url.startswith("sqlite:"):
                raise ValueError(
                    "Unsafe prod configuration: SQLite is forbidden as the central prod database"
                )
            if self.database_migration_url is not None and (
                self.database_migration_url.get_secret_value().startswith("sqlite:")
            ):
                raise ValueError(
                    "Unsafe prod configuration: SQLite is forbidden as the prod migration database"
                )
            lowered_url = db_url.lower()
            for marker in _UNSAFE_PROD_CREDENTIAL_MARKERS:
                if marker in lowered_url:
                    raise ValueError(
                        "Unsafe prod configuration: placeholder or dev-only "
                        "database credentials detected"
                    )

        return self

    @property
    def effective_migration_url(self) -> str:
        """Return GV_DATABASE_MIGRATION_URL if set, otherwise GV_DATABASE_URL."""
        if self.database_migration_url is not None:
            return self.database_migration_url.get_secret_value()
        return self.database_url.get_secret_value()


def _validate_db_url_scheme(url: str, field_name: str) -> None:
    if not (url.startswith("sqlite:") or url.startswith("postgresql+psycopg:")):
        raise ValueError(
            f"{field_name} must use 'sqlite://...' or 'postgresql+psycopg://...' (psycopg 3)"
        )
    try:
        parse_database_url(url)
    except DatabaseUrlError:
        raise ValueError(
            f"{field_name} is not a valid database URL; percent-encode reserved "
            "characters in the password"
        ) from None


class SettingsValidationError(RuntimeError):
    """Sanitized startup settings error exposing only field names and error types."""

    def __init__(self, message: str, *, diagnostics: list[dict[str, str]]) -> None:
        super().__init__(message)
        self.diagnostics = diagnostics


def extract_safe_validation_diagnostics(exc: ValidationError) -> list[dict[str, str]]:
    """Return sanitized validation diagnostics containing field names and error types only."""
    diagnostics: list[dict[str, str]] = []
    for err in exc.errors(include_input=False, include_context=False, include_url=False):
        loc_parts = err.get("loc", ())
        field_name = ".".join(str(part) for part in loc_parts) if loc_parts else "__root__"
        error_type = str(err.get("type", "validation_error"))
        diagnostics.append({"field": field_name, "type": error_type})
    return diagnostics


def format_settings_validation_error(exc: ValidationError) -> str:
    """Format a startup validation failure using field names and error types only."""
    diagnostics = extract_safe_validation_diagnostics(exc)
    if not diagnostics:
        return "Invalid GrainVision settings: validation_error"
    items = ", ".join(f"{item['field']} ({item['type']})" for item in diagnostics)
    return f"Invalid GrainVision settings: {items}"
