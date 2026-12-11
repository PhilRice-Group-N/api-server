"""Read-only queries for queued and sealed analysis results."""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from app.models.analysis import JobQueue
from app.models.capture import CaptureSession, ImagePair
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
    ) -> list[tuple[JobQueue, AnalysisRun | None]]:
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
        return list(
            self.session.execute(
                query.order_by(JobQueue.created_at.desc(), JobQueue.run_id.desc()).limit(limit)
            ).all()
        )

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
