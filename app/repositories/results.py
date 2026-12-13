"""Read-only queries for queued and sealed analysis results."""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from app.models.analysis import JobQueue, ModelArtifact
from app.models.capture import CaptureSession, ImagePair, Sample
from app.models.devices import SyncInbox
from app.models.results import AnalysisRun, KernelMeasurement, RunSeal


class ResultsRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def job(self, run_id: UUID) -> JobQueue | None:
        return self.session.execute(
            select(JobQueue).where(JobQueue.run_id == run_id)
        ).scalar_one_or_none()

    def run(self, run_id: UUID) -> AnalysisRun | None:
        return self.session.get(AnalysisRun, run_id)

    def imported_device(self, run_id: UUID) -> UUID | None:
        return self.session.execute(
            select(SyncInbox.device_id).where(
                SyncInbox.run_id == run_id,
                SyncInbox.event_type == "analysis_run_upload",
            )
        ).scalar_one_or_none()

    def seal(self, run_id: UUID) -> RunSeal | None:
        return self.session.get(RunSeal, run_id)

    def history(
        self,
        *,
        after: tuple[object, UUID] | None,
        limit: int,
        image_pair_id: UUID | None,
        owner_id: UUID | None,
        operator_id: UUID | None = None,
    ) -> list[tuple[JobQueue | None, AnalysisRun | None]]:
        query = select(JobQueue, AnalysisRun).outerjoin(
            AnalysisRun, AnalysisRun.job_id == JobQueue.id
        )
        if image_pair_id is not None:
            query = query.where(JobQueue.image_pair_id == image_pair_id)
        if operator_id is not None:
            query = (
                query.outerjoin(ImagePair, ImagePair.id == JobQueue.image_pair_id)
                .outerjoin(CaptureSession, CaptureSession.id == ImagePair.session_id)
                .where(
                    or_(
                        JobQueue.requested_by_user_id == operator_id,
                        CaptureSession.created_by_user_id == operator_id,
                        CaptureSession.operator_user_id == operator_id,
                    )
                )
            )
        elif owner_id is not None:
            query = query.where(JobQueue.requested_by_user_id == owner_id)
        if after is not None:
            query = query.where(
                or_(
                    JobQueue.created_at < after[0],
                    and_(JobQueue.created_at == after[0], JobQueue.run_id < after[1]),
                )
            )
        job_rows = list(
            self.session.execute(
                query.order_by(JobQueue.created_at.desc(), JobQueue.run_id.desc()).limit(limit)
            ).all()
        )
        imported = select(AnalysisRun).where(AnalysisRun.origin == "edge_import")
        if image_pair_id is not None:
            imported = imported.where(AnalysisRun.image_pair_id == image_pair_id)
        if operator_id is not None:
            imported = (
                imported.join(ImagePair, ImagePair.id == AnalysisRun.image_pair_id)
                .join(CaptureSession, CaptureSession.id == ImagePair.session_id)
                .where(
                    or_(
                        CaptureSession.created_by_user_id == operator_id,
                        CaptureSession.operator_user_id == operator_id,
                    )
                )
            )
        elif owner_id is not None:
            return job_rows
        if after is not None:
            imported = imported.where(
                or_(
                    AnalysisRun.created_at < after[0],
                    and_(AnalysisRun.created_at == after[0], AnalysisRun.id < after[1]),
                )
            )
        run_rows = (
            self.session.execute(
                imported.order_by(AnalysisRun.created_at.desc(), AnalysisRun.id.desc()).limit(limit)
            )
            .scalars()
            .all()
        )
        combined = [*job_rows, *((None, run) for run in run_rows)]
        combined.sort(
            key=lambda item: (
                item[0].created_at if item[0] is not None else item[1].created_at,
                item[0].run_id if item[0] is not None else item[1].id,
            ),
            reverse=True,
        )
        return combined[:limit]

    def kernels(self, run_id: UUID, *, after: int | None, limit: int) -> list[KernelMeasurement]:
        query = select(KernelMeasurement).where(KernelMeasurement.run_id == run_id)
        if after is not None:
            query = query.where(KernelMeasurement.kernel_index > after)
        return list(
            self.session.execute(query.order_by(KernelMeasurement.kernel_index).limit(limit))
            .scalars()
            .all()
        )

    def all_kernels(self, run_id: UUID) -> list[KernelMeasurement]:
        return list(
            self.session.execute(
                select(KernelMeasurement)
                .where(KernelMeasurement.run_id == run_id)
                .order_by(KernelMeasurement.kernel_index)
            )
            .scalars()
            .all()
        )

    def pair(self, pair_id: UUID) -> ImagePair | None:
        return self.session.get(ImagePair, pair_id)

    def sample_exists(self, sample_id: UUID) -> bool:
        return self.session.get(Sample, sample_id) is not None

    def run_summary_context(self, run_id: UUID) -> tuple[AnalysisRun, UUID, UUID, str] | None:
        row = self.session.execute(
            select(AnalysisRun, CaptureSession.sample_id, CaptureSession.id, ModelArtifact.arm_code)
            .join(RunSeal, RunSeal.run_id == AnalysisRun.id)
            .join(ImagePair, ImagePair.id == AnalysisRun.image_pair_id)
            .join(CaptureSession, CaptureSession.id == ImagePair.session_id)
            .join(ModelArtifact, ModelArtifact.id == AnalysisRun.model_artifact_id)
            .where(AnalysisRun.id == run_id)
        ).one_or_none()
        return None if row is None else (row[0], row[1], row[2], row[3])

    def sealed_sample_runs(
        self,
        sample_id: UUID,
        *,
        after: tuple[object, UUID] | None,
        limit: int,
        operator_id: UUID | None = None,
        model_arm: str | None = None,
        run_id: UUID | None = None,
    ) -> list[tuple[AnalysisRun, UUID, UUID, str]]:
        query = (
            select(AnalysisRun, CaptureSession.sample_id, CaptureSession.id, ModelArtifact.arm_code)
            .join(RunSeal, RunSeal.run_id == AnalysisRun.id)
            .join(ImagePair, ImagePair.id == AnalysisRun.image_pair_id)
            .join(CaptureSession, CaptureSession.id == ImagePair.session_id)
            .join(ModelArtifact, ModelArtifact.id == AnalysisRun.model_artifact_id)
            .outerjoin(JobQueue, JobQueue.id == AnalysisRun.job_id)
            .where(CaptureSession.sample_id == sample_id)
        )
        if model_arm is not None:
            query = query.where(ModelArtifact.arm_code == model_arm)
        if run_id is not None:
            query = query.where(AnalysisRun.id == run_id)
        if operator_id is not None:
            query = query.where(
                or_(
                    JobQueue.requested_by_user_id == operator_id,
                    CaptureSession.created_by_user_id == operator_id,
                    CaptureSession.operator_user_id == operator_id,
                )
            )
        if after is not None:
            query = query.where(
                or_(
                    AnalysisRun.created_at < after[0],
                    and_(AnalysisRun.created_at == after[0], AnalysisRun.id < after[1]),
                )
            )
        rows = self.session.execute(
            query.order_by(AnalysisRun.created_at.desc(), AnalysisRun.id.desc()).limit(limit)
        ).all()
        return [(row[0], row[1], row[2], row[3]) for row in rows]

    def operator_pair_access(self, pair_id: UUID, user_id: UUID) -> bool:
        return (
            self.session.execute(
                select(CaptureSession.id)
                .join(ImagePair, ImagePair.session_id == CaptureSession.id)
                .where(
                    ImagePair.id == pair_id,
                    or_(
                        CaptureSession.created_by_user_id == user_id,
                        CaptureSession.operator_user_id == user_id,
                    ),
                )
            ).scalar_one_or_none()
            is not None
        )
