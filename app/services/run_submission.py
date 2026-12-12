"""Submission boundary for dashboard run requests."""

from __future__ import annotations

from app.config import Settings
from app.core_adapter.runtime import compute_config_sha256
from app.domain.identity_contract import Principal
from app.schemas.results import RunEnqueueRequest
from app.services.artifact_registry import ArtifactRegistry
from app.services.job_queue import EnqueueResult, JobQueueService, JobRequestError


def submit_run(
    engine, settings: Settings, principal: Principal, body: RunEnqueueRequest
) -> EnqueueResult:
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
    )
