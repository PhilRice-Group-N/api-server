"""Short transaction service for durable jobs and live leases."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass
from uuid import UUID, uuid4

from sqlalchemy import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import Settings
from app.core_adapter.runtime import (
    InferenceInputError,
    apply_runtime_config,
    requires_nir,
    validate_calibration_reference,
)
from app.db.clock import db_now_ms
from app.db.utc import utc_now
from app.models.analysis import CalibrationProfile, JobQueue, ModelArtifact
from app.models.capture import ImagePair
from app.repositories import jobs
from app.repositories.results import ResultsRepository
from app.services.artifact_registry import (
    ArtifactChecksumMismatch,
    ArtifactError,
    ArtifactMissing,
    ArtifactRegistry,
)


class IdempotencyKeyReuse(ValueError):
    code = "idempotency_key_reuse"


class JobRequestError(ValueError):
    code = "invalid_job_request"


class CalibrationReferenceUnavailable(JobRequestError):
    code = "calibration_reference_unavailable"


class JobServiceUnavailable(Exception):
    pass


class JobAccessError(ValueError):
    code = "forbidden"


@dataclass(frozen=True)
class EnqueueResult:
    job_id: UUID
    run_id: UUID
    status: str
    replayed: bool


@dataclass(frozen=True)
class ClaimedJob:
    job_id: UUID
    run_id: UUID
    lease_generation: int
    attempt_no: int
    worker_lease_id: str


class JobQueueService:
    def __init__(
        self,
        engine: Engine,
        settings: Settings | None = None,
        registry: ArtifactRegistry | None = None,
    ) -> None:
        self.engine = engine
        self.settings = settings or Settings()
        self.registry = registry

    def _replay(self, row, digest: str) -> EnqueueResult:
        if row.request_sha256 != digest:
            raise IdempotencyKeyReuse("idempotency key was used for a different request")
        return EnqueueResult(row.id, row.run_id, row.status, True)

    def enqueue(
        self,
        *,
        principal,
        idempotency_key: str,
        image_pair_id: UUID,
        model_artifact_id: UUID,
        quantification_paradigm: str,
        runtime_config: dict[str, object],
        config_sha256: str,
        calibration_profile_id: UUID | None = None,
        parent_masks_source_run_id: UUID | None = None,
        inference_location: str = "host_api",
    ) -> EnqueueResult:
        user_id = getattr(principal, "user_id", None)
        device_id = getattr(principal, "device_id", None)
        if (user_id is None) == (device_id is None):
            raise JobRequestError("exactly one requester is required")
        if (
            not isinstance(idempotency_key, str)
            or not 1 <= len(idempotency_key) <= 200
            or any(ord(c) < 33 or ord(c) > 126 for c in idempotency_key)
        ):
            raise JobRequestError(
                "idempotency key must be 1..200 printable non-whitespace ASCII characters"
            )
        if parent_masks_source_run_id is not None:
            raise JobRequestError("parent_masks_source_run_id is unavailable pending OD-04")
        key = f"{'user' if user_id else 'device'}:{user_id or device_id}:{idempotency_key}"
        body = dict(
            image_pair_id=str(image_pair_id),
            model_artifact_id=str(model_artifact_id),
            quantification_paradigm=quantification_paradigm,
            runtime_config=runtime_config,
            config_sha256=config_sha256,
            calibration_profile_id=str(calibration_profile_id) if calibration_profile_id else None,
            parent_masks_source_run_id=None,
            inference_location=inference_location,
        )
        digest = hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
                "utf-8"
            )
        ).hexdigest()
        # Resolve the first replay before state checks: an accepted artifact may be retired later.
        with Session(self.engine) as session:
            existing = jobs.by_key(session, key)
            if existing is not None:
                return self._replay(existing, digest)
        with Session(self.engine) as session:
            pair = session.get(ImagePair, image_pair_id)
            if pair is None:
                raise JobRequestError("image pair does not exist")
            role = getattr(principal, "role", None)
            if role is not None and role not in {"admin", "researcher", "operator"}:
                raise JobAccessError("requester cannot submit runs")
            if role == "operator" and not ResultsRepository(session).operator_pair_access(
                image_pair_id, user_id
            ):
                raise JobAccessError("requester cannot access image pair")
            if session.get(ModelArtifact, model_artifact_id) is None:
                raise JobRequestError("model artifact does not exist")
            nir_present = pair.nir_sha256 is not None
            if quantification_paradigm == "paradigm_2_modular_nir":
                if not nir_present or calibration_profile_id is None:
                    raise JobRequestError("paradigm 2 requires valid calibration and NIR")
                calibration = session.get(CalibrationProfile, calibration_profile_id)
                if (
                    calibration is None
                    or not calibration.is_valid
                    or (calibration.valid_until is not None and calibration.valid_until < utc_now())
                ):
                    raise JobRequestError("paradigm 2 requires valid calibration and NIR")
                reference_input = {
                    key: getattr(calibration, key)
                    for key in (
                        "is_valid",
                        "px_per_mm",
                        "reprojection_rms_px",
                        "image_width_px",
                        "image_height_px",
                        "nir_chalky_polarity",
                    )
                }
                reference_input["is_expired"] = False
        if quantification_paradigm == "paradigm_2_modular_nir":
            try:
                validate_calibration_reference(reference_input, str(calibration_profile_id))
            except InferenceInputError as exc:
                if exc.code == "calibration_reference_unavailable":
                    raise CalibrationReferenceUnavailable from exc
                raise JobRequestError("paradigm 2 calibration is invalid") from exc
        if self.registry is not None:
            try:
                manifest = self.registry.resolve(model_artifact_id)
                apply_runtime_config(manifest, runtime_config, config_sha256)
                if requires_nir(manifest) and not nir_present:
                    raise JobRequestError("model arm requires NIR")
            except (ArtifactMissing, ArtifactChecksumMismatch, OSError) as exc:
                with Session(self.engine) as session:
                    existing = jobs.by_key(session, key)
                    if existing is not None:
                        return self._replay(existing, digest)
                raise JobServiceUnavailable from exc
            except (ArtifactError, InferenceInputError) as exc:
                with Session(self.engine) as session:
                    existing = jobs.by_key(session, key)
                    if existing is not None:
                        return self._replay(existing, digest)
                raise JobRequestError("artifact or runtime configuration is invalid") from exc
        with Session(self.engine) as session, session.begin():
            existing = jobs.by_key(session, key)
            if existing is not None:
                return self._replay(existing, digest)
            pair = session.get(ImagePair, image_pair_id)
            if pair is None:
                raise JobRequestError("image pair does not exist")
            role = getattr(principal, "role", None)
            if role is not None and role not in {"admin", "researcher", "operator"}:
                raise JobAccessError("requester cannot submit runs")
            if role == "operator" and not ResultsRepository(session).operator_pair_access(
                image_pair_id, user_id
            ):
                raise JobAccessError("requester cannot access image pair")
            artifact = session.get(ModelArtifact, model_artifact_id)
            if artifact is None or artifact.retired_at is not None:
                raise JobRequestError("model artifact does not exist or is retired")
            calibration = (
                session.get(CalibrationProfile, calibration_profile_id)
                if calibration_profile_id is not None
                else None
            )
            if calibration_profile_id is not None and calibration is None:
                raise JobRequestError("calibration profile does not exist")
            if quantification_paradigm == "paradigm_2_modular_nir" and (
                calibration is None
                or not calibration.is_valid
                or (calibration.valid_until is not None and calibration.valid_until < utc_now())
                or pair.nir_sha256 is None
            ):
                raise JobRequestError("paradigm 2 requires valid calibration and NIR")
            job_id, run_id = uuid4(), uuid4()
            try:
                with session.begin_nested():
                    session.execute(
                        JobQueue.__table__.insert().values(
                            id=job_id,
                            run_id=run_id,
                            idempotency_key=key,
                            request_sha256=digest,
                            image_pair_id=image_pair_id,
                            model_artifact_id=model_artifact_id,
                            quantification_paradigm=quantification_paradigm,
                            runtime_config_json=runtime_config,
                            config_sha256=config_sha256,
                            calibration_profile_id=calibration_profile_id,
                            parent_masks_source_run_id=None,
                            inference_location=inference_location,
                            requested_by_user_id=user_id,
                            requested_by_device_id=device_id,
                            status="queued",
                            attempt_count=0,
                            max_attempts=self.settings.max_attempts,
                            lease_generation=0,
                            next_attempt_at_ms=db_now_ms(),
                            created_at=utc_now(),
                            updated_at=utc_now(),
                        )
                    )
            except IntegrityError:
                raced = jobs.by_key(session, key)
                if raced is None:
                    raise
                return self._replay(raced, digest)
            return EnqueueResult(job_id, run_id, "queued", False)

    def claim_next(self, worker_lease_id: str, *, ttl_ms: int | None = None) -> ClaimedJob | None:
        if not worker_lease_id:
            raise ValueError("worker_lease_id is required")
        with Session(self.engine) as session, session.begin():
            row = jobs.claim(
                session,
                worker_lease_id,
                self.settings.lease_ttl_seconds * 1000 if ttl_ms is None else ttl_ms,
            )
            return (
                None
                if row is None
                else ClaimedJob(
                    row.id, row.run_id, row.lease_generation, row.attempt_count, worker_lease_id
                )
            )

    def renew(self, claimed: ClaimedJob) -> bool:
        with Session(self.engine) as session, session.begin():
            row = jobs.fenced_update(
                session,
                claimed.job_id,
                claimed.worker_lease_id,
                claimed.lease_generation,
                lease_expires_at_ms=db_now_ms() + self.settings.lease_ttl_seconds * 1000,
                updated_at=utc_now(),
            )
            return row is not None

    def complete(self, claimed: ClaimedJob, publish: Callable[[Session], None]) -> bool:
        with Session(self.engine) as session, session.begin():
            row = jobs.fenced_update(
                session,
                claimed.job_id,
                claimed.worker_lease_id,
                claimed.lease_generation,
                status="succeeded",
                finished_at=utc_now(),
                lease_expires_at_ms=None,
                updated_at=utc_now(),
            )
            if row is None:
                return False
            jobs.close_attempt(session, claimed.job_id, claimed.lease_generation, "succeeded")
            publish(session)
            return True

    def fail(self, claimed: ClaimedJob, *, permanent: bool, error: str) -> bool:
        message = error[:2000]
        with Session(self.engine) as session, session.begin():
            job = jobs.lock_job(session, claimed.job_id)
            if job is None:
                return False
            exhausted = permanent or job.attempt_count >= job.max_attempts
            backoff_ms = (
                self.settings.retry_backoff_base_seconds * (2 ** (job.attempt_count - 1)) * 1000
            )
            row = jobs.fenced_update(
                session,
                claimed.job_id,
                claimed.worker_lease_id,
                claimed.lease_generation,
                status="failed" if exhausted else "queued",
                worker_lease_id=None,
                lease_expires_at_ms=None,
                next_attempt_at_ms=db_now_ms() + backoff_ms,
                last_error=message,
                last_error_class="permanent" if permanent else "transient",
                finished_at=utc_now() if exhausted else None,
                updated_at=utc_now(),
            )
            if row is None:
                return False
            outcome = "failed_permanent" if permanent else "failed_transient"
            jobs.close_attempt(session, claimed.job_id, claimed.lease_generation, outcome, message)
            return True

    def sweep_expired(self, limit: int = 100) -> int:
        with Session(self.engine) as session:
            candidates = jobs.expired_candidates(session, limit)
        swept = 0
        for job_id, generation in candidates:
            with Session(self.engine) as session, session.begin():
                job = jobs.lock_job(session, job_id)
                if job is None:
                    continue
                backoff_ms = (
                    self.settings.retry_backoff_base_seconds * (2 ** (job.attempt_count - 1)) * 1000
                )
                swept += jobs.expire(session, job_id, generation, backoff_ms) is not None
        return swept
