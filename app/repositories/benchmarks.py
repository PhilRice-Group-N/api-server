"""Benchmark database access; callers own transactions."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.benchmarks import DatasetVersion, EvaluationMetric, EvaluationReport


def report_by_identity(session: Session, dataset_id, gate: str, label: str, version: str):
    return session.scalar(
        select(EvaluationReport).where(
            EvaluationReport.dataset_version_id == dataset_id,
            EvaluationReport.gate == gate,
            EvaluationReport.experiment_label == label,
            EvaluationReport.report_version == version,
        )
    )


def list_rows(session: Session, gate: str | None = None):
    stmt = (
        select(EvaluationReport, DatasetVersion, EvaluationMetric)
        .join(DatasetVersion, EvaluationReport.dataset_version_id == DatasetVersion.id)
        .join(EvaluationMetric, EvaluationMetric.report_id == EvaluationReport.id)
        .order_by(EvaluationReport.created_at, EvaluationReport.id, EvaluationMetric.id)
    )
    if gate:
        stmt = stmt.where(EvaluationReport.gate == gate)
    return session.execute(stmt).all()
