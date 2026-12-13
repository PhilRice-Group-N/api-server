"""Read-only queries for sealed runs and kernel records used in analytics summaries."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.models.analysis import JobQueue, ModelArtifact
from app.models.capture import CaptureSession, Cultivar, Device, ImagePair, Sample
from app.models.results import AnalysisRun, KernelMeasurement, RunSeal


@dataclass(frozen=True, slots=True)
class SealedRunAnalyticsRow:
    run_id: UUID
    created_at: datetime
    sample_id: UUID
    cultivar_id: UUID | None
    cultivar_nsic_code: str | None
    cultivar_common_name: str | None
    device_id: UUID | None
    device_display_name: str | None
    model_arm: str


class AnalyticsRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def sealed_runs(
        self,
        *,
        operator_id: UUID | None = None,
        created_from: datetime | None = None,
        created_to: datetime | None = None,
        cultivar_id: UUID | None = None,
        device_id: UUID | None = None,
        model_arm: str | None = None,
        sample_id: UUID | None = None,
    ) -> list[SealedRunAnalyticsRow]:
        query = (
            select(
                AnalysisRun.id,
                AnalysisRun.created_at,
                CaptureSession.sample_id,
                Cultivar.id,
                Cultivar.nsic_code,
                Cultivar.common_name,
                Device.id,
                Device.display_name,
                ModelArtifact.arm_code,
            )
            .join(RunSeal, RunSeal.run_id == AnalysisRun.id)
            .join(ImagePair, ImagePair.id == AnalysisRun.image_pair_id)
            .join(CaptureSession, CaptureSession.id == ImagePair.session_id)
            .join(Sample, Sample.id == CaptureSession.sample_id)
            .outerjoin(Cultivar, Cultivar.id == Sample.cultivar_id)
            .outerjoin(Device, Device.id == CaptureSession.device_id)
            .join(ModelArtifact, ModelArtifact.id == AnalysisRun.model_artifact_id)
            .outerjoin(JobQueue, JobQueue.id == AnalysisRun.job_id)
        )
        if operator_id is not None:
            query = query.where(
                or_(
                    JobQueue.requested_by_user_id == operator_id,
                    CaptureSession.created_by_user_id == operator_id,
                    CaptureSession.operator_user_id == operator_id,
                )
            )
        if created_from is not None:
            query = query.where(AnalysisRun.created_at >= created_from)
        if created_to is not None:
            query = query.where(AnalysisRun.created_at <= created_to)
        if cultivar_id is not None:
            query = query.where(Sample.cultivar_id == cultivar_id)
        if device_id is not None:
            query = query.where(CaptureSession.device_id == device_id)
        if model_arm is not None:
            query = query.where(ModelArtifact.arm_code == model_arm)
        if sample_id is not None:
            query = query.where(CaptureSession.sample_id == sample_id)

        rows = self.session.execute(
            query.order_by(AnalysisRun.created_at.asc(), AnalysisRun.id.asc())
        ).all()
        return [SealedRunAnalyticsRow(*row) for row in rows]

    def kernels_by_run(self, run_ids: list[UUID]) -> dict[UUID, list[dict[str, object]]]:
        if not run_ids:
            return {}
        rows = self.session.execute(
            select(KernelMeasurement.run_id, KernelMeasurement.record_json)
            .where(KernelMeasurement.run_id.in_(run_ids))
            .order_by(KernelMeasurement.run_id, KernelMeasurement.kernel_index)
        ).all()
        grouped: dict[UUID, list[dict[str, object]]] = {run_id: [] for run_id in run_ids}
        for run_id, record_json in rows:
            grouped[run_id].append(record_json)
        return grouped
