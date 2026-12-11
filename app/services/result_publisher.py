"""Transactional publisher callback for a successfully fenced job completion."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core_adapter.grainvision_results import seal_payload, validate_mask, validate_record
from app.db.utc import utc_now
from app.models.analysis import JobQueue, ModelArtifact
from app.models.results import AnalysisRun, KernelMeasurement, PredictedInstance, RunSeal


class ResultPublishError(ValueError):
    """Permanent malformed-result failure; the queue transaction must roll back."""

    code = "invalid_result"


class MaskTooLarge(ResultPublishError):
    code = "mask_too_large"


@dataclass(frozen=True)
class PublishPayload:
    run_id: UUID
    manifest: Mapping[str, Any]
    kernels: Sequence[Mapping[str, Any]] = field(default_factory=tuple)
    predicted_instances: Sequence[Mapping[str, Any]] = field(default_factory=tuple)


def build_publish(payload: PublishPayload) -> Callable[[Session], None]:
    """Return a callback that inserts the seal last inside JobQueueService.complete."""

    def publish(session: Session) -> None:
        job = session.execute(
            select(JobQueue).where(JobQueue.run_id == payload.run_id)
        ).scalar_one_or_none()
        if job is None or job.status != "succeeded" or job.parent_masks_source_run_id is not None:
            raise ResultPublishError("job is not fenced or parent mask reuse is unavailable")
        artifact = session.get(ModelArtifact, job.model_artifact_id)
        if artifact is None:
            raise ResultPublishError("model artifact missing")
        if not isinstance(payload.manifest, Mapping):
            raise ResultPublishError("manifest must be an object")
        manifest = dict(payload.manifest)
        provenance = {
            "run_id": str(payload.run_id),
            "job_id": str(job.id),
            "image_pair_id": str(job.image_pair_id),
            "model_artifact_id": str(job.model_artifact_id),
            "model_artifact_sha256": artifact.sha256,
            "config_sha256": job.config_sha256,
            "inference_location": job.inference_location,
            "quantification_paradigm": job.quantification_paradigm,
            "parent_masks_source_run_id": None,
        }
        if any(key in manifest and manifest[key] != value for key, value in provenance.items()):
            raise ResultPublishError("manifest provenance disagrees with job")
        manifest.update(provenance)
        records = []
        for raw in payload.kernels:
            try:
                record = validate_record(dict(raw))
            except Exception as exc:
                raise ResultPublishError("invalid core kernel record") from exc
            if (
                record.run_id != str(payload.run_id)
                or record.image_pair_id != str(job.image_pair_id)
                or record.model_artifact_sha256 != artifact.sha256
                or record.inference_location != job.inference_location
                or record.quantification_paradigm != job.quantification_paradigm
                or record.runtime_config.config_sha256 != job.config_sha256
            ):
                raise ResultPublishError("kernel provenance disagrees with job")
            for mask in (record.grain_mask_rle, record.clipped_chalk_rle):
                if mask is not None:
                    try:
                        validate_mask(mask.model_dump(mode="json"))
                    except ValueError as exc:
                        if str(exc) == "mask_too_large":
                            raise MaskTooLarge("mask_too_large") from exc
                        raise ResultPublishError("invalid kernel mask") from exc
            records.append(record)
        if len({record.kernel_index for record in records}) != len(records):
            raise ResultPublishError("duplicate kernel index")
        if len({record.kernel_id for record in records}) != len(records):
            raise ResultPublishError("duplicate kernel id")
        records.sort(key=lambda record: record.kernel_index)
        instances = []
        for index, raw in enumerate(payload.predicted_instances, start=1):
            value = dict(raw)
            try:
                mask = value["mask_rle"]
                mask_hash, width, height = validate_mask(mask)
                bbox = value["bbox_xyxy_px"]
                if (
                    len(bbox) != 4
                    or bbox[0] < 0
                    or bbox[1] < 0
                    or bbox[2] <= bbox[0]
                    or bbox[3] <= bbox[1]
                ):
                    raise ValueError("invalid bbox")
                instance = {
                    "instance_index": index,
                    "class_code": str(value["class_code"]),
                    "mask_rle": mask,
                    "mask_sha256": mask_hash,
                    "mask_width_px": width,
                    "mask_height_px": height,
                    "bbox_xyxy_px": bbox,
                    "confidence": value.get("confidence"),
                }
            except ValueError as exc:
                if str(exc) == "mask_too_large":
                    raise MaskTooLarge("mask_too_large") from exc
                raise ResultPublishError("invalid predicted instance") from exc
            except (KeyError, TypeError) as exc:
                raise ResultPublishError("invalid predicted instance") from exc
            instances.append(instance)
        json_bytes, csv_bytes, json_sha, csv_sha = seal_payload(manifest, records, instances)
        session.add(
            AnalysisRun(
                id=payload.run_id,
                job_id=job.id,
                image_pair_id=job.image_pair_id,
                model_artifact_id=job.model_artifact_id,
                config_sha256=job.config_sha256,
                artifact_sha256=artifact.sha256,
                quantification_paradigm=job.quantification_paradigm,
                inference_location=job.inference_location,
                parent_masks_source_run_id=None,
                manifest_json=manifest,
                created_at=utc_now(),
            )
        )
        session.flush()
        for instance in instances:
            session.add(
                PredictedInstance(
                    id=uuid4(),
                    run_id=payload.run_id,
                    instance_index=instance["instance_index"],
                    class_code=instance["class_code"],
                    mask_rle_json=instance["mask_rle"],
                    mask_sha256=instance["mask_sha256"],
                    mask_width_px=instance["mask_width_px"],
                    mask_height_px=instance["mask_height_px"],
                    bbox_xyxy_px=instance["bbox_xyxy_px"],
                    confidence=instance["confidence"],
                )
            )
        for record in records:
            session.add(
                KernelMeasurement(
                    id=uuid4(),
                    run_id=payload.run_id,
                    kernel_index=record.kernel_index,
                    kernel_id=record.kernel_id,
                    measurement_validity=record.measurement_validity,
                    is_eligible_for_chalkiness=record.is_eligible_for_chalkiness,
                    grain_pixels=record.grain_pixels,
                    chalky_pixels=record.chalky_pixels,
                    r_chalk=record.r_chalk,
                    record_json=record.model_dump(mode="json"),
                )
            )
        session.flush()
        session.add(
            RunSeal(
                run_id=payload.run_id,
                manifest_json=manifest,
                json_bytes=json_bytes,
                csv_bytes=csv_bytes,
                json_sha256=json_sha,
                csv_sha256=csv_sha,
                sealed_at=utc_now(),
            )
        )
        session.flush()

    return publish
