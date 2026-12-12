"""Immutable research benchmark mappings."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    CHAR,
    Float,
    ForeignKey,
    Index,
    Integer,
    Text,
    UniqueConstraint,
    Uuid,
    cast,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.utc import UtcDateTime
from app.models.identity import IdentityBase


class DatasetVersion(IdentityBase):
    __tablename__ = "dataset_versions"
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    version_tag: Mapped[str] = mapped_column(Text, unique=True)
    manifest_sha256: Mapped[str] = mapped_column(
        CHAR(64), ForeignKey("gv.assets.sha256", ondelete="RESTRICT")
    )
    split_strategy: Mapped[str] = mapped_column(Text)
    rights_confirmation_ref: Mapped[str | None] = mapped_column(Text)
    frozen_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)


class EvaluationReport(IdentityBase):
    __tablename__ = "evaluation_reports"
    __table_args__ = (
        UniqueConstraint(
            "dataset_version_id",
            "gate",
            "experiment_label",
            "report_version",
            name="uq_report_identity_version",
        ),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    report_sha256: Mapped[str] = mapped_column(
        CHAR(64), ForeignKey("gv.assets.sha256", ondelete="RESTRICT"), unique=True
    )
    dataset_version_id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("gv.dataset_versions.id", ondelete="RESTRICT")
    )
    gate: Mapped[str] = mapped_column(Text)
    experiment_label: Mapped[str] = mapped_column(Text)
    report_version: Mapped[str] = mapped_column(Text)
    producer_git_sha: Mapped[str] = mapped_column(CHAR(40))
    ai_core_version: Mapped[str] = mapped_column(Text)
    reference_snapshot_sha256: Mapped[str] = mapped_column(
        CHAR(64), ForeignKey("gv.assets.sha256", ondelete="RESTRICT")
    )
    ingested_by_user_id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("gv.users.id", ondelete="RESTRICT")
    )
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)


class EvaluationMetric(IdentityBase):
    __tablename__ = "evaluation_metrics"
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    report_id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("gv.evaluation_reports.id", ondelete="RESTRICT")
    )
    model_artifact_id: Mapped[UUID | None] = mapped_column(
        Uuid, ForeignKey("gv.model_artifacts.id", ondelete="RESTRICT")
    )
    model_family: Mapped[str] = mapped_column(Text)
    model_arm: Mapped[str] = mapped_column(Text)
    quantification_paradigm: Mapped[str | None] = mapped_column(Text)
    seed: Mapped[int | None] = mapped_column(Integer)
    split: Mapped[str] = mapped_column(Text)
    stratum: Mapped[str] = mapped_column(Text)
    evaluation_unit: Mapped[str] = mapped_column(Text)
    population: Mapped[str] = mapped_column(Text)
    n_denominator: Mapped[int] = mapped_column(Integer)
    metric_name: Mapped[str] = mapped_column(Text)
    value: Mapped[float] = mapped_column(Float)
    ci_low: Mapped[float | None] = mapped_column(Float)
    ci_high: Mapped[float | None] = mapped_column(Float)
    n_samples: Mapped[int | None] = mapped_column(Integer)
    n_kernels: Mapped[int | None] = mapped_column(Integer)


Index(
    "uq_metric_identity",
    EvaluationMetric.report_id,
    func.coalesce(cast(EvaluationMetric.model_artifact_id, Text), ""),
    EvaluationMetric.model_family,
    EvaluationMetric.model_arm,
    func.coalesce(EvaluationMetric.quantification_paradigm, ""),
    func.coalesce(EvaluationMetric.seed, -2147483648),
    EvaluationMetric.split,
    EvaluationMetric.stratum,
    EvaluationMetric.evaluation_unit,
    EvaluationMetric.population,
    EvaluationMetric.n_denominator,
    EvaluationMetric.metric_name,
    unique=True,
)
