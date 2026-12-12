"""Append-only result mappings; scientific records remain core-owned JSON documents."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    CHAR,
    JSON,
    Boolean,
    CheckConstraint,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.utc import UtcDateTime
from app.models.identity import IdentityBase

_DOC = JSON(none_as_null=True).with_variant(JSONB(none_as_null=True), "postgresql")


class AnalysisRun(IdentityBase):
    __tablename__ = "analysis_runs"
    __table_args__ = (
        Index("ix_analysis_runs_pair", "image_pair_id", "created_at", "id"),
        CheckConstraint(
            "(origin = 'server_worker') = (job_id IS NOT NULL)", name="ck_analysis_run_origin_job"
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    origin: Mapped[str] = mapped_column(
        Text, default="server_worker", server_default="server_worker"
    )
    job_id: Mapped[UUID | None] = mapped_column(
        Uuid, ForeignKey("gv.job_queue.id", ondelete="RESTRICT"), unique=True
    )
    image_pair_id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("gv.image_pairs.id", ondelete="RESTRICT")
    )
    model_artifact_id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("gv.model_artifacts.id", ondelete="RESTRICT")
    )
    config_sha256: Mapped[str] = mapped_column(CHAR(64))
    artifact_sha256: Mapped[str] = mapped_column(CHAR(64))
    quantification_paradigm: Mapped[str] = mapped_column(Text)
    inference_location: Mapped[str] = mapped_column(Text)
    parent_masks_source_run_id: Mapped[UUID | None] = mapped_column(Uuid)
    manifest_json: Mapped[dict[str, object]] = mapped_column(_DOC)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)


class PredictedInstance(IdentityBase):
    __tablename__ = "predicted_instances"
    __table_args__ = (UniqueConstraint("run_id", "instance_index", name="uq_predicted_run_index"),)
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    run_id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("gv.analysis_runs.id", ondelete="RESTRICT")
    )
    instance_index: Mapped[int] = mapped_column(Integer)
    class_code: Mapped[str] = mapped_column(Text)
    mask_rle_json: Mapped[dict[str, object]] = mapped_column(_DOC)
    mask_sha256: Mapped[str] = mapped_column(CHAR(64))
    mask_width_px: Mapped[int] = mapped_column(Integer)
    mask_height_px: Mapped[int] = mapped_column(Integer)
    bbox_xyxy_px: Mapped[list[int]] = mapped_column(_DOC)
    confidence: Mapped[float | None] = mapped_column(Float)


class KernelMeasurement(IdentityBase):
    __tablename__ = "kernel_measurements"
    __table_args__ = (
        UniqueConstraint("run_id", "kernel_index", name="uq_kernel_run_index"),
        UniqueConstraint("run_id", "kernel_id", name="uq_kernel_run_id"),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    run_id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("gv.analysis_runs.id", ondelete="RESTRICT")
    )
    kernel_index: Mapped[int] = mapped_column(Integer)
    kernel_id: Mapped[str] = mapped_column(Text)
    measurement_validity: Mapped[str] = mapped_column(Text)
    is_eligible_for_chalkiness: Mapped[bool] = mapped_column(Boolean)
    grain_pixels: Mapped[int | None] = mapped_column(Integer)
    chalky_pixels: Mapped[int | None] = mapped_column(Integer)
    r_chalk: Mapped[float | None] = mapped_column(Float)
    record_json: Mapped[dict[str, object]] = mapped_column(_DOC)


class RunSeal(IdentityBase):
    __tablename__ = "run_seals"
    run_id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("gv.analysis_runs.id", ondelete="RESTRICT"), primary_key=True
    )
    manifest_json: Mapped[dict[str, object]] = mapped_column(_DOC)
    json_bytes: Mapped[bytes] = mapped_column(LargeBinary)
    csv_bytes: Mapped[bytes] = mapped_column(LargeBinary)
    json_sha256: Mapped[str] = mapped_column(CHAR(64))
    csv_sha256: Mapped[str] = mapped_column(CHAR(64))
    sealed_at: Mapped[datetime] = mapped_column(UtcDateTime)
