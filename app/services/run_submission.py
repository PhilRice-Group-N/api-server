"""Submission boundary for dashboard run requests."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.core_adapter.runtime import compute_config_sha256
from app.domain.identity_contract import DevicePrincipal, Principal
from app.models.analysis import CalibrationProfile
from app.models.capture import CaptureSession, ImagePair
from app.schemas.results import RunEnqueueRequest
from app.services.artifact_registry import ArtifactRegistry
from app.services.job_queue import EnqueueResult, JobQueueService, JobRequestError


def submit_run(
    engine,
    settings: Settings,
    principal: Principal | DevicePrincipal,
    body: RunEnqueueRequest,
    *,
    inference_location: str = "host_api",
) -> EnqueueResult:
    if isinstance(principal, DevicePrincipal):
        with Session(engine) as session:
            pair = session.execute(
                select(ImagePair, CaptureSession)
                .join(CaptureSession, CaptureSession.id == ImagePair.session_id)
                .where(ImagePair.id == body.image_pair_id)
            ).one_or_none()
            if (
                pair is None
                or pair.ImagePair.ingested_via != "edge_sync"
                or pair.ImagePair.ingested_by_device_id != principal.device_id
                or pair.CaptureSession.device_id != principal.device_id
            ):
                raise EdgeRunEligibilityError("not_found", 404)
            if pair.CaptureSession.capture_source == "dataset_replay":
                raise EdgeRunEligibilityError("capture_source_ineligible", 422)
            if body.calibration_profile_id is not None:
                profile = session.get(CalibrationProfile, body.calibration_profile_id)
                if profile is None or profile.device_id not in (None, principal.device_id):
                    raise JobRequestError("calibration profile is invalid")
    config = body.runtime_config
    if "config_sha256" in config:
        raise JobRequestError("config_sha256 is server-owned")
    try:
        digest = compute_config_sha256(config)
    except (TypeError, ValueError) as exc:
        raise JobRequestError("runtime configuration is invalid") from exc
    queue = JobQueueService(engine, settings, ArtifactRegistry(engine, settings.artifact_root))
    return queue.enqueue(
        principal=principal,
        idempotency_key=body.idempotency_key,
        image_pair_id=body.image_pair_id,
        model_artifact_id=body.model_artifact_id,
        quantification_paradigm=body.quantification_paradigm,
        runtime_config=config,
        config_sha256=digest,
        calibration_profile_id=body.calibration_profile_id,
        inference_location=inference_location,
    )


class EdgeRunEligibilityError(Exception):
    def __init__(self, code: str, status_code: int) -> None:
        self.code = code
        self.status_code = status_code
