"""Atomic import of a provisional AI research report."""

import hashlib
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.models.benchmarks import DatasetVersion, EvaluationMetric, EvaluationReport
from app.models.capture import Asset
from app.repositories.benchmarks import report_by_identity
from app.schemas.benchmarks import ReportIn


class ReportConflict(ValueError):
    """An immutable report identity or dataset version was reused with different content."""


def _verify_asset(blob_store, sha256: str) -> None:
    with blob_store.open_verified(sha256) as stream:
        while stream.read(1024 * 1024):
            pass


def ingest_report(
    path: Path,
    expected_sha256: str,
    user_id: UUID,
    session_factory: sessionmaker[Session],
    blob_store,
) -> UUID:
    """Validate bytes and referenced blobs before opening the write transaction."""
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ValueError("Report SHA-256 mismatch")
    payload = ReportIn.model_validate_json(raw)
    for digest in {expected_sha256, payload.manifest_sha256, payload.reference_snapshot_sha256}:
        _verify_asset(blob_store, digest)
    now = datetime.now(UTC)
    try:
        return _insert_report(payload, expected_sha256, user_id, session_factory, now)
    except IntegrityError:
        # The losing writer must discard its transaction before observing the winner.
        resolved, dataset_exists = _resolve_lost_race(payload, expected_sha256, session_factory)
        if resolved is not None:
            return resolved
        if not dataset_exists:
            raise  # not a unique race this service can explain: surface the original error
    # Dataset version now exists: likely lost its creation race. Retry once; a repeat failure that
    # is not a replay or conflict is re-raised unchanged.
    try:
        return _insert_report(payload, expected_sha256, user_id, session_factory, now)
    except IntegrityError:
        resolved, _ = _resolve_lost_race(payload, expected_sha256, session_factory)
        if resolved is not None:
            return resolved
        raise


def _resolve_lost_race(payload, expected_sha256, session_factory):
    """Return (replayed report id, dataset exists); raise ReportConflict for conflicting content."""
    with session_factory() as session:
        existing = session.scalar(
            select(EvaluationReport).where(EvaluationReport.report_sha256 == expected_sha256)
        )
        if existing is not None:
            return existing.id, True
        dataset = session.scalar(
            select(DatasetVersion).where(DatasetVersion.version_tag == payload.dataset_version_tag)
        )
        if dataset is None:
            return None, False
        if (
            dataset.manifest_sha256 != payload.manifest_sha256
            or dataset.split_strategy != payload.split_strategy
            or dataset.rights_confirmation_ref != payload.rights_confirmation_ref
        ):
            raise ReportConflict("Dataset version conflicts with its frozen metadata")
        if report_by_identity(
            session, dataset.id, payload.gate, payload.experiment_label, payload.report_version
        ):
            raise ReportConflict("Report identity and version already have different content")
        return None, True


def _insert_report(payload, expected_sha256, user_id, session_factory, now):
    with session_factory.begin() as session:
        hashes = {expected_sha256, payload.manifest_sha256, payload.reference_snapshot_sha256}
        present = set(session.scalars(select(Asset.sha256).where(Asset.sha256.in_(hashes))))
        if present != hashes:
            raise ValueError("Report references an unregistered asset")
        existing_hash = session.scalar(
            select(EvaluationReport).where(EvaluationReport.report_sha256 == expected_sha256)
        )
        if existing_hash:
            return existing_hash.id
        dataset = session.scalar(
            select(DatasetVersion).where(DatasetVersion.version_tag == payload.dataset_version_tag)
        )
        if dataset:
            if (
                dataset.manifest_sha256 != payload.manifest_sha256
                or dataset.split_strategy != payload.split_strategy
                or dataset.rights_confirmation_ref != payload.rights_confirmation_ref
            ):
                raise ReportConflict("Dataset version conflicts with its frozen metadata")
        else:
            dataset = DatasetVersion(
                id=uuid4(),
                version_tag=payload.dataset_version_tag,
                manifest_sha256=payload.manifest_sha256,
                split_strategy=payload.split_strategy,
                rights_confirmation_ref=payload.rights_confirmation_ref,
                frozen_at=now,
                created_at=now,
            )
            session.add(dataset)
            session.flush()
        if report_by_identity(
            session, dataset.id, payload.gate, payload.experiment_label, payload.report_version
        ):
            raise ReportConflict("Report identity and version already have different content")
        report = EvaluationReport(
            id=uuid4(),
            report_sha256=expected_sha256,
            dataset_version_id=dataset.id,
            gate=payload.gate,
            experiment_label=payload.experiment_label,
            report_version=payload.report_version,
            producer_git_sha=payload.producer_git_sha,
            ai_core_version=payload.ai_core_version,
            reference_snapshot_sha256=payload.reference_snapshot_sha256,
            ingested_by_user_id=user_id,
            created_at=now,
        )
        session.add(report)
        session.flush()
        for row in payload.metrics:
            session.add(EvaluationMetric(id=uuid4(), report_id=report.id, **row.model_dump()))
        session.flush()
        return report.id
