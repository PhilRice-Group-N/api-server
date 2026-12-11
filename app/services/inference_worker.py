"""Single-process durable inference worker."""

from __future__ import annotations

import logging
import platform
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from uuid import uuid4

from sqlalchemy.orm import Session

from app.config import Settings
from app.core_adapter.runtime import OnnxArmPredictor, apply_runtime_config, infer
from app.db.utc import utc_now
from app.domain.storage_contract import BlobStoreError, BlobStoreUnavailable
from app.models.analysis import CalibrationProfile, JobQueue, ModelArtifact
from app.models.capture import CaptureSession, Cultivar, ImagePair, Sample
from app.services.artifact_registry import (
    ArtifactChecksumMismatch,
    ArtifactError,
    ArtifactMissing,
    ArtifactRegistry,
    ArtifactUnsupported,
)
from app.services.job_queue import JobQueueService
from app.services.result_publisher import PublishPayload, ResultPublishError, build_publish


class InferenceWorker:
    def __init__(
        self,
        engine,
        settings: Settings,
        storage,
        registry: ArtifactRegistry,
        predictor_factory=OnnxArmPredictor,
        worker_lease_id: str | None = None,
        hardware_profile: str | None = None,
    ) -> None:
        self.engine = engine
        self.settings = settings
        self.storage = storage
        self.registry = registry
        self.predictor_factory = predictor_factory
        self.queue = JobQueueService(engine, settings)
        self.worker_lease_id = worker_lease_id or str(uuid4())
        self.hardware_profile = hardware_profile or platform.machine()
        self.queue.sweep_expired()

    def _context(self, claimed):
        with Session(self.engine) as session:
            job = session.get(JobQueue, claimed.job_id)
            pair = session.get(ImagePair, job.image_pair_id)
            capture = session.get(CaptureSession, pair.session_id)
            sample = session.get(Sample, capture.sample_id)
            cultivar = session.get(Cultivar, sample.cultivar_id) if sample.cultivar_id else None
            artifact = session.get(ModelArtifact, job.model_artifact_id)
            calibration = (
                session.get(CalibrationProfile, job.calibration_profile_id)
                if job.calibration_profile_id
                else None
            )
            context = {
                "run_id": str(claimed.run_id),
                "sample_id": str(sample.id),
                "session_id": str(capture.id),
                "image_pair_id": str(pair.id),
                "cultivar_code": cultivar.nsic_code if cultivar else None,
                "dataset_version": artifact.dataset_version_tag,
                "capture_source": capture.capture_source,
                "inference_location": job.inference_location,
                "hardware_profile": self.hardware_profile,
                "quantification_paradigm": job.quantification_paradigm,
                "config_sha256": job.config_sha256,
                "runtime_config": dict(job.runtime_config_json or {}),
                "precision": artifact.precision,
                "artifact_identity_sha256": artifact.artifact_identity_sha256,
                "artifact_id": artifact.id,
                "rgb_sha256": pair.rgb_sha256,
                "nir_sha256": pair.nir_sha256,
                "calibration_profile_id": str(calibration.id) if calibration else None,
                "calibration": (
                    {
                        key: getattr(calibration, key)
                        for key in (
                            "is_valid",
                            "px_per_mm",
                            "reprojection_rms_px",
                            "image_width_px",
                            "image_height_px",
                            "valid_until",
                            "nir_chalky_polarity",
                            "nir_clear_min",
                            "nir_clear_max",
                            "nir_chalky_min",
                            "nir_chalky_max",
                        )
                    }
                    if calibration
                    else None
                ),
                "worker_lease_id": claimed.worker_lease_id,
                "lease_generation": claimed.lease_generation,
                "attempt": claimed.attempt_no,
            }
            if calibration:
                context["calibration"]["is_expired"] = (
                    calibration.valid_until is not None and calibration.valid_until < utc_now()
                )
            return context

    @contextmanager
    def _heartbeat(self, claimed) -> Iterator[threading.Event]:
        """Renew the lease every heartbeat_seconds while a long step runs; set the event on loss."""
        stop, lost = threading.Event(), threading.Event()

        def beat() -> None:
            while not stop.wait(self.settings.heartbeat_seconds):
                try:
                    if not self.queue.renew(claimed):
                        lost.set()
                        return
                except Exception as exc:  # transient; the lease TTL covers missed beats
                    logging.warning("lease renewal failed: %s", type(exc).__name__)

        thread = threading.Thread(target=beat, name="lease-heartbeat", daemon=True)
        thread.start()
        try:
            yield lost
        finally:
            stop.set()
            thread.join()

    def run_once(self) -> bool:
        self.queue.sweep_expired()
        claimed = self.queue.claim_next(self.worker_lease_id)
        if claimed is None:
            return False
        try:
            context = self._context(claimed)
            manifest = self.registry.resolve(context["artifact_id"])
            if not self.queue.renew(claimed):
                return False
            with self.storage.open_verified(context["rgb_sha256"]) as source:
                rgb = source.read()
            nir = None
            if context["nir_sha256"]:
                with self.storage.open_verified(context["nir_sha256"]) as source:
                    nir = source.read()
            manifest = apply_runtime_config(
                manifest, context["runtime_config"], context["config_sha256"]
            )
            if not self.queue.renew(claimed):
                return False
            with self._heartbeat(claimed) as lost:
                try:
                    predictor = self.predictor_factory(manifest)
                except FileNotFoundError as exc:
                    raise ArtifactMissing("artifact file missing") from exc
                except ValueError as exc:
                    if "SHA-256 mismatch" in str(exc):
                        raise ArtifactChecksumMismatch("artifact checksum mismatch") from exc
                    raise ArtifactUnsupported(
                        "artifact channels or ONNX format unsupported"
                    ) from exc
                except Exception as exc:
                    raise ArtifactUnsupported("artifact could not be loaded") from exc
                result_manifest, kernels, instances = infer(manifest, predictor, rgb, nir, context)
            if lost.is_set() or not self.queue.renew(claimed):
                return False
            return self.queue.complete(
                claimed,
                build_publish(PublishPayload(claimed.run_id, result_manifest, kernels, instances)),
            )
        except (ArtifactError, ResultPublishError, ValueError) as exc:
            code = getattr(exc, "code", "core_output_invalid")
            return self.queue.fail(claimed, permanent=True, error=code)
        except BlobStoreUnavailable:
            return self.queue.fail(claimed, permanent=False, error="storage_unavailable")
        except BlobStoreError:
            return self.queue.fail(claimed, permanent=True, error="input_asset_invalid")
        except Exception as exc:
            logging.error("inference failed: %s", type(exc).__name__)
            return self.queue.fail(claimed, permanent=True, error="inference_failed")
