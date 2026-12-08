"""M3 calibration, artifact, and durable job mappings."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    CHAR,
    JSON,
    BigInteger,
    Boolean,
    Float,
    ForeignKey,
    Index,
    Integer,
    Text,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.utc import UtcDateTime
from app.models.identity import IdentityBase

_DOC = JSON(none_as_null=True).with_variant(JSONB(none_as_null=True), "postgresql")


class CalibrationProfile(IdentityBase):
    __tablename__ = "calibration_profiles"
    __table_args__ = (
        Index(
            "uq_calibration_device_version",
            "device_id",
            "version_tag",
            unique=True,
            postgresql_where=text("device_id IS NOT NULL"),
            sqlite_where=text("device_id IS NOT NULL"),
        ),
        Index(
            "uq_calibration_global_version",
            "version_tag",
            unique=True,
            postgresql_where=text("device_id IS NULL"),
            sqlite_where=text("device_id IS NULL"),
        ),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    device_id: Mapped[UUID | None] = mapped_column(
        Uuid, ForeignKey("gv.devices.id", ondelete="RESTRICT")
    )
    version_tag: Mapped[str] = mapped_column(Text)
    image_width_px: Mapped[int] = mapped_column(Integer)
    image_height_px: Mapped[int] = mapped_column(Integer)
    px_per_mm: Mapped[float | None] = mapped_column(Float)
    reprojection_rms_px: Mapped[float | None] = mapped_column(Float)
    nir_chalky_polarity: Mapped[str | None] = mapped_column(Text)
    nir_clear_min: Mapped[float | None] = mapped_column(Float)
    nir_clear_max: Mapped[float | None] = mapped_column(Float)
    nir_chalky_min: Mapped[float | None] = mapped_column(Float)
    nir_chalky_max: Mapped[float | None] = mapped_column(Float)
    residual_mean_px: Mapped[float | None] = mapped_column(Float)
    residual_p95_px: Mapped[float | None] = mapped_column(Float)
    residual_max_px: Mapped[float | None] = mapped_column(Float)
    residual_measurement_source: Mapped[str | None] = mapped_column(Text)
    warp_model: Mapped[str | None] = mapped_column(Text)
    is_valid: Mapped[bool] = mapped_column(Boolean)
    calibrated_at: Mapped[datetime] = mapped_column(UtcDateTime)
    valid_until: Mapped[datetime | None] = mapped_column(UtcDateTime)
    calibration_report_sha256: Mapped[str | None] = mapped_column(
        CHAR(64), ForeignKey("gv.assets.sha256", ondelete="RESTRICT")
    )
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)


class ModelArtifact(IdentityBase):
    __tablename__ = "model_artifacts"
    __table_args__ = (
        UniqueConstraint(
            "family",
            "arm_code",
            "version_tag",
            "precision",
            "runtime_format",
            name="uq_model_artifact_version",
        ),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    family: Mapped[str] = mapped_column(Text)
    arm_code: Mapped[str] = mapped_column(Text)
    version_tag: Mapped[str] = mapped_column(Text)
    runtime_format: Mapped[str] = mapped_column(Text)
    precision: Mapped[str] = mapped_column(Text)
    sha256: Mapped[str] = mapped_column(
        CHAR(64), ForeignKey("gv.assets.sha256", ondelete="RESTRICT")
    )
    secondary_sha256: Mapped[str | None] = mapped_column(
        CHAR(64), ForeignKey("gv.assets.sha256", ondelete="RESTRICT")
    )
    artifact_manifest_sha256: Mapped[str] = mapped_column(
        CHAR(64), ForeignKey("gv.assets.sha256", ondelete="RESTRICT")
    )
    artifact_identity_sha256: Mapped[str] = mapped_column(CHAR(64), unique=True)
    input_channels: Mapped[int] = mapped_column(Integer)
    input_size: Mapped[int] = mapped_column(Integer)
    class_map_json: Mapped[dict[str, object]] = mapped_column(_DOC)
    training_manifest_sha256: Mapped[str | None] = mapped_column(
        CHAR(64), ForeignKey("gv.assets.sha256", ondelete="RESTRICT")
    )
    dataset_version_tag: Mapped[str | None] = mapped_column(Text)
    license_id: Mapped[str | None] = mapped_column(Text)
    registered_by_user_id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("gv.users.id", ondelete="RESTRICT")
    )
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)
    retired_at: Mapped[datetime | None] = mapped_column(UtcDateTime)


class JobQueue(IdentityBase):
    __tablename__ = "job_queue"
    __table_args__ = (
        Index(
            "ix_job_queue_ready",
            "next_attempt_at_ms",
            postgresql_where=text("status = 'queued'"),
            sqlite_where=text("status = 'queued'"),
        ),
        Index(
            "ix_job_queue_expiring",
            "lease_expires_at_ms",
            postgresql_where=text("status = 'running'"),
            sqlite_where=text("status = 'running'"),
        ),
        Index("ix_job_queue_image_pair", "image_pair_id"),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    run_id: Mapped[UUID] = mapped_column(Uuid, unique=True)
    idempotency_key: Mapped[str] = mapped_column(Text, unique=True)
    request_sha256: Mapped[str] = mapped_column(CHAR(64))
    image_pair_id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("gv.image_pairs.id", ondelete="RESTRICT")
    )
    model_artifact_id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("gv.model_artifacts.id", ondelete="RESTRICT")
    )
    quantification_paradigm: Mapped[str] = mapped_column(Text)
    runtime_config_json: Mapped[dict[str, object]] = mapped_column(_DOC)
    config_sha256: Mapped[str] = mapped_column(CHAR(64))
    calibration_profile_id: Mapped[UUID | None] = mapped_column(
        Uuid, ForeignKey("gv.calibration_profiles.id", ondelete="RESTRICT")
    )
    parent_masks_source_run_id: Mapped[UUID | None] = mapped_column(Uuid)
    inference_location: Mapped[str] = mapped_column(Text)
    requested_by_user_id: Mapped[UUID | None] = mapped_column(
        Uuid, ForeignKey("gv.users.id", ondelete="RESTRICT")
    )
    requested_by_device_id: Mapped[UUID | None] = mapped_column(
        Uuid, ForeignKey("gv.devices.id", ondelete="RESTRICT")
    )
    status: Mapped[str] = mapped_column(Text, server_default="queued")
    attempt_count: Mapped[int] = mapped_column(Integer, server_default="0")
    max_attempts: Mapped[int] = mapped_column(Integer)
    worker_lease_id: Mapped[str | None] = mapped_column(Text)
    lease_generation: Mapped[int] = mapped_column(Integer, server_default="0")
    lease_expires_at_ms: Mapped[int | None] = mapped_column(BigInteger)
    next_attempt_at_ms: Mapped[int] = mapped_column(BigInteger)
    last_error: Mapped[str | None] = mapped_column(Text)
    last_error_class: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)
    updated_at: Mapped[datetime] = mapped_column(UtcDateTime)
    finished_at: Mapped[datetime | None] = mapped_column(UtcDateTime)


class JobAttempt(IdentityBase):
    __tablename__ = "job_attempts"
    __table_args__ = (
        UniqueConstraint("job_id", "attempt_no", name="uq_attempt_number"),
        UniqueConstraint("job_id", "lease_generation", name="uq_attempt_generation"),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    job_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("gv.job_queue.id", ondelete="RESTRICT"))
    attempt_no: Mapped[int] = mapped_column(Integer)
    lease_generation: Mapped[int] = mapped_column(Integer)
    worker_lease_id: Mapped[str] = mapped_column(Text)
    started_at: Mapped[datetime] = mapped_column(UtcDateTime)
    ended_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    outcome: Mapped[str | None] = mapped_column(Text)
    error_message: Mapped[str | None] = mapped_column(Text)
