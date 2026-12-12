"""Device-serialized capture sync with durable receipts and conflict quarantine."""

from __future__ import annotations

import hashlib
import io
from contextlib import ExitStack
from dataclasses import dataclass
from types import SimpleNamespace
from uuid import UUID, uuid4

from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import EdgeRunQualification
from app.core_adapter.capture_qc import CaptureQcPort, CaptureQcUnavailable
from app.core_adapter.grainvision_results import (
    RunManifestValidatorUnavailable,
    RunScienceRejected,
    validate_run_science,
)
from app.db.utc import utc_now
from app.domain.identity_contract import DevicePrincipal
from app.domain.storage_contract import (
    BlobIntegrityError,
    BlobNotFound,
    BlobStore,
    BlobStoreUnavailable,
)
from app.domain.sync_contract import canonical_payload, event_digest
from app.repositories import devices, sync
from app.schemas.edge import EdgeSyncRequest, SyncReceipt
from app.services.account_lifecycle import decode_cursor, encode_cursor
from app.services.assets import AssetService
from app.services.image_probe import ImageProbeError, probe_spooled_image, stream_to_spool
from app.services.result_publisher import PublishPayload, ResultPublishError, publish_result

PAYLOAD_MEDIA_TYPE = "application/vnd.grainvision.sync-payload+json"


@dataclass(slots=True)
class SyncError(Exception):
    code: str
    status_code: int
    message: str
    details: dict[str, object]


class _NeedPrepare(Exception):
    pass


def _error(code: str, status: int, message: str, **details: object) -> SyncError:
    return SyncError(code, status, message, details)


def _receipt(row, status: str) -> SyncReceipt:
    return SyncReceipt(
        status=status,
        receipt_id=row["id"],
        device_id=row["device_id"],
        idempotency_key=row["idempotency_key"],
        payload_sha256=row["payload_sha256"],
        event_type=row["event_type"],
        image_pair_id=row["image_pair_id"],
        run_id=row["run_id"],
    )


class EdgeSyncService:
    def __init__(
        self,
        engine: Engine,
        store: BlobStore,
        assets: AssetService,
        qc: CaptureQcPort,
        *,
        max_upload_bytes: int,
        max_image_pixels: int,
        edge_run_qualifications: list[EdgeRunQualification] | None = None,
    ) -> None:
        self.engine = engine
        self.store = store
        self.assets = assets
        self.qc = qc
        self.max_upload_bytes = max_upload_bytes
        self.max_image_pixels = max_image_pixels
        self.edge_run_qualifications = edge_run_qualifications or []

    def _submit_run(
        self, principal: DevicePrincipal, body: EdgeSyncRequest
    ) -> tuple[SyncReceipt, bool]:
        payload = body.payload
        if event_digest(body.event_type, payload.model_dump(mode="python")) != body.payload_sha256:
            raise _error("payload_digest_mismatch", 422, "Payload digest does not match.")
        qualified = any(
            entry.device_id == principal.device_id
            and entry.runtime == payload.runtime
            and entry.ai_core_version == payload.ai_core_version
            and entry.model_artifact_id == payload.model_artifact_id
            and entry.model_artifact_identity_sha256 == payload.model_artifact_identity_sha256
            for entry in self.edge_run_qualifications
        )
        if not qualified:
            raise _error("edge_runtime_unqualified", 403, "Device runtime is not qualified.")
        with self.engine.connect() as conn:
            old = sync.inbox(conn, principal.device_id, body.idempotency_key)
        if old is not None:
            return self._replay_run(principal, body, old)
        # Ownership, blob hashing and validation run before the write lock is taken.
        pair, session_row = self._check_run(principal, payload)
        try:
            validate_run_science(payload.manifest, payload.kernels, payload.summary)
        except (RunManifestValidatorUnavailable, RunScienceRejected) as exc:
            raise _error(exc.code, 422, "Scientific validation did not accept the run.") from None
        for record in payload.kernels:
            if (
                record.get("sample_id") != str(session_row["sample_id"])
                or record.get("session_id") != str(session_row["id"])
                or record.get("capture_source") != session_row["capture_source"]
                or record.get("ai_core_version") != payload.ai_core_version
            ):
                raise _error("invalid_result", 422, "Kernel provenance disagrees with capture.")
        frame = [pair["height_px"], pair["width_px"]]
        masks = [item.get("mask_rle") for item in payload.predicted_instances]
        for record in payload.kernels:
            masks += [
                record[key]
                for key in ("grain_mask_rle", "clipped_chalk_rle")
                if record.get(key) is not None
            ]
        if any(not isinstance(m, dict) or m.get("size") != frame for m in masks):
            raise _error("invalid_result", 422, "Mask dimensions do not match the capture.")
        verified = {
            "ai_core_version": payload.ai_core_version,
            "runtime": payload.runtime,
            "model_artifact_identity_sha256": payload.model_artifact_identity_sha256,
            "calibration_profile_id": str(payload.calibration_profile_id)
            if payload.calibration_profile_id
            else None,
        }
        if any(payload.manifest.get(k, v) != v for k, v in verified.items()):
            raise _error("invalid_result", 422, "Manifest provenance disagrees with the run.")
        source = SimpleNamespace(
            id=None,
            image_pair_id=pair["id"],
            model_artifact_id=payload.model_artifact_id,
            config_sha256=payload.config_sha256,
            inference_location="local_edge_pi5",
            quantification_paradigm=payload.quantification_paradigm,
        )
        old = None
        try:
            with Session(self.engine) as db, db.begin():
                conn = db.connection()
                self._lock_device(conn, principal.device_id)
                old = sync.inbox(conn, principal.device_id, body.idempotency_key)
                if old is None:
                    if sync.run_exists(conn, payload.run_id):
                        raise _error("duplicate_run", 409, "This run already exists.")
                    publish_result(
                        db,
                        PublishPayload(
                            payload.run_id,
                            {**payload.manifest, **verified},
                            payload.kernels,
                            payload.predicted_instances,
                        ),
                        source,
                        payload.model_artifact_sha256,
                    )
                    sync.insert_inbox(
                        db.connection(),
                        dict(
                            id=uuid4(),
                            device_id=principal.device_id,
                            idempotency_key=body.idempotency_key,
                            payload_sha256=body.payload_sha256,
                            event_type=body.event_type,
                            image_pair_id=None,
                            run_id=payload.run_id,
                            committed_at=utc_now(),
                        ),
                    )
        except ResultPublishError as exc:
            raise _error(exc.code, 422, "Run result is invalid.") from None
        except IntegrityError:
            raise _error("duplicate_run", 409, "This run already exists.") from None
        if old is not None:
            return self._replay_run(principal, body, old)
        with self.engine.connect() as conn:
            committed = sync.inbox(conn, principal.device_id, body.idempotency_key)
        return _receipt(committed, "committed"), False

    def _replay_run(self, principal, body, old) -> tuple[SyncReceipt, bool]:
        if old["payload_sha256"] == body.payload_sha256:
            return _receipt(old, "acknowledged_replay"), True
        self._quarantine(principal, body, old["payload_sha256"])
        raise self._conflict_error(body.idempotency_key, old["payload_sha256"], body.payload_sha256)

    def _check_run(self, principal: DevicePrincipal, payload):
        with self.engine.connect() as conn:  # short read; released before hashing
            owned = sync.owned_pair(conn, payload.image_pair_id, principal.device_id)
            artifact = sync.model_artifact(conn, payload.model_artifact_id)
            calibration = (
                sync.calibration(conn, payload.calibration_profile_id)
                if payload.calibration_profile_id
                else None
            )
        if owned is None:
            raise _error("forbidden", 403, "This action is not permitted.")
        pair, session_row = owned
        if session_row["capture_source"] != "pi5_conveyor_v2":
            raise _error("invalid_result", 422, "Capture source cannot carry a Pi 5 run.")
        if (
            artifact is None
            or artifact["retired_at"] is not None
            or artifact["sha256"] != payload.model_artifact_sha256
            or artifact["artifact_identity_sha256"] != payload.model_artifact_identity_sha256
        ):
            raise _error("model_identity_mismatch", 422, "Model identity does not match.")
        if (pair["rgb_sha256"], pair["nir_sha256"]) != (payload.rgb_sha256, payload.nir_sha256):
            raise _error("input_hash_mismatch", 422, "Input hashes do not match the capture.")
        needs_calibration = payload.quantification_paradigm == "paradigm_2_modular_nir"
        if (needs_calibration and payload.calibration_profile_id is None) or (
            payload.calibration_profile_id is not None
            and (
                calibration is None
                or calibration["device_id"] != principal.device_id
                or not calibration["is_valid"]
                or (calibration["valid_until"] and calibration["valid_until"] <= utc_now())
            )
        ):
            raise _error("calibration_invalid", 422, "Calibration is unavailable.")
        for digest in (
            pair["rgb_sha256"],
            pair["nir_sha256"],
            artifact["sha256"],
            artifact["secondary_sha256"],
            artifact["artifact_manifest_sha256"],
        ):
            if digest is None:
                continue
            try:
                with self.store.open_verified(digest) as stream:
                    while stream.read(1 << 20):
                        pass
            except (BlobNotFound, BlobIntegrityError, BlobStoreUnavailable):
                raise _error(
                    "asset_missing", 422, "Referenced asset blob is unavailable."
                ) from None
        return pair, session_row

    def _lock_device(self, conn, device_id: UUID) -> None:
        row = devices.device(conn, device_id, lock=True)
        if row is None or row["status"] != "active":
            raise _error("device_unauthorized", 401, "Device authentication failed.")

    def _conflict_error(self, key: str, expected: str, received: str) -> SyncError:
        return _error(
            "idempotency_digest_conflict",
            409,
            "Idempotency key has a different payload.",
            idempotency_key=key,
            expected_payload_sha256=expected,
            received_payload_sha256=received,
            disposition="quarantined_for_operator_review",
        )

    def _quarantine(self, principal: DevicePrincipal, body: EdgeSyncRequest, expected: str) -> None:
        payload_bytes = canonical_payload(
            body.payload.model_dump(mode="python"), event_type=body.event_type
        )
        payload_digest = hashlib.sha256(payload_bytes).hexdigest()
        # AssetService durably publishes and registers the blob before the conflict row commits.
        self.assets.register(
            io.BytesIO(payload_bytes),
            media_type=PAYLOAD_MEDIA_TYPE,
            first_registered_role="sync_payload",
            expected_sha256=payload_digest,
        )
        with self.engine.begin() as conn:
            self._lock_device(conn, principal.device_id)
            if sync.conflict(conn, principal.device_id, body.idempotency_key, body.payload_sha256):
                return
            sync.insert_conflict(
                conn,
                dict(
                    id=uuid4(),
                    device_id=principal.device_id,
                    idempotency_key=body.idempotency_key,
                    expected_payload_sha256=expected,
                    received_payload_sha256=body.payload_sha256,
                    received_payload_asset_sha256=payload_digest,
                    received_at=utc_now(),
                    resolution="pending",
                ),
            )

    def _probe_asset(self, digest: str, role: str, capture_source: str, stack: ExitStack):
        with self.engine.connect() as conn:  # short read; no connection held while hashing
            row = sync.asset(conn, digest)
        if (
            row is None
            or row["purged_at"] is not None
            or not row["media_type"].startswith("image/")
        ):
            raise _error("missing_dependency", 422, "Referenced asset is unavailable.")
        if row["storage_backend"] != self.store.backend_name:
            raise _error("asset_missing", 422, "Referenced asset blob is unavailable.")
        try:
            stream = stack.enter_context(self.store.open_verified(digest))
            upload = stack.enter_context(
                stream_to_spool(stream, max_upload_bytes=self.max_upload_bytes)
            )
            probe = probe_spooled_image(
                upload,
                role=role,
                capture_source=capture_source,
                max_image_pixels=self.max_image_pixels,
            )
        except (BlobNotFound, BlobIntegrityError, BlobStoreUnavailable):
            raise _error("asset_missing", 422, "Referenced asset blob is unavailable.") from None
        except ImageProbeError as exc:
            raise _error(exc.code, exc.status_code, exc.message, **exc.details) from None
        if (
            probe.sha256 != digest
            or probe.byte_size != row["byte_size"]
            or probe.width_px != row["width_px"]
            or probe.height_px != row["height_px"]
            or probe.media_type != row["media_type"]
        ):
            raise _error("asset_missing", 422, "Referenced asset blob is unavailable.")
        return probe, upload

    def _check_refs(self, conn, principal: DevicePrincipal, payload):
        if sync.sample(conn, payload.sample_id) is None:
            raise _error("missing_dependency", 422, "Referenced sample is unavailable.")
        session = sync.session(conn, payload.session_id)
        if session is not None:
            if session["created_by_device_id"] != principal.device_id:
                raise _error("forbidden", 403, "This action is not permitted.")
            if (
                session["sample_id"] != payload.sample_id
                or session["device_id"] != payload.device_id
                or session["capture_source"] != payload.capture_source
                or session["started_at"] != payload.session_started_at
                or session["notes"] is not None
            ):
                raise _error("immutable_record", 409, "Capture session is immutable.")
        if sync.pair(conn, payload.image_pair_id, payload.session_id, payload.frame_index):
            raise _error("immutable_record", 409, "This image pair slot is immutable.")
        if payload.nir_sha256 == payload.rgb_sha256:
            raise _error("validation_error", 422, "RGB and NIR assets must differ.")
        return session

    def _prepare(self, payload):
        """Probe blobs and run QC; returns (rgb probe, qc, {sha: asset metadata snapshot})."""
        with ExitStack() as stack:
            rgb, rgb_upload = self._probe_asset(
                payload.rgb_sha256, "rgb", payload.capture_source, stack
            )
            nir_result = (
                self._probe_asset(payload.nir_sha256, "nir", payload.capture_source, stack)
                if payload.nir_sha256
                else None
            )
            nir, nir_upload = nir_result if nir_result else (None, None)
            if nir and (rgb.width_px, rgb.height_px) != (nir.width_px, nir.height_px):
                raise _error(
                    "pair_dimension_mismatch", 422, "RGB and NIR image dimensions must match."
                )
            try:
                qc = self.qc.evaluate(
                    rgb=rgb,
                    nir=nir,
                    capture_source=payload.capture_source,
                    rgb_source=rgb_upload.rewind(),
                    nir_source=nir_upload.rewind() if nir_upload else None,
                )
            except CaptureQcUnavailable:
                raise _error(
                    "capture_qc_unavailable", 503, "Capture QC is temporarily unavailable."
                ) from None
        assets = {
            p.sha256: (p.byte_size, p.width_px, p.height_px, p.media_type)
            for p in (rgb, nir)
            if p is not None
        }
        return rgb, qc, assets

    def submit(self, principal: DevicePrincipal, body: EdgeSyncRequest) -> tuple[SyncReceipt, bool]:
        if body.event_type == "analysis_run_upload":
            return self._submit_run(principal, body)
        if body.event_type != "capture_pair_upload":
            raise _error("unsupported_event_type", 422, "Event type is not supported.")
        payload = body.payload
        if event_digest(body.event_type, payload.model_dump(mode="python")) != body.payload_sha256:
            raise _error("payload_digest_mismatch", 422, "Payload digest does not match.")
        if payload.device_id != principal.device_id:
            raise _error("forbidden", 403, "This action is not permitted.")
        expected: str | None = None
        prepared = None
        with self.engine.connect() as conn:
            # Read-only pre-phase: no write lock is held while blobs are hashed and QC runs.
            fresh = sync.inbox(conn, principal.device_id, body.idempotency_key) is None
            if fresh:
                try:
                    self._check_refs(conn, principal, payload)
                except SyncError:
                    fresh = False  # the locked phase re-checks and raises or replays
        if fresh:
            prepared = self._prepare(payload)
        while True:
            try:
                with self.engine.begin() as conn:
                    self._lock_device(conn, principal.device_id)
                    old = sync.inbox(conn, principal.device_id, body.idempotency_key)
                    if old is not None:
                        if old["payload_sha256"] == body.payload_sha256:
                            return _receipt(old, "acknowledged_replay"), True
                        expected = old["payload_sha256"]
                    else:
                        session = self._check_refs(conn, principal, payload)
                        if prepared is None:  # state changed since the pre-phase; rare
                            raise _NeedPrepare
                        rgb, qc, assets = prepared
                        for digest, meta in assets.items():
                            row = sync.asset(conn, digest)
                            if (
                                row is None
                                or row["purged_at"] is not None
                                or (
                                    row["byte_size"],
                                    row["width_px"],
                                    row["height_px"],
                                    row["media_type"],
                                )
                                != meta
                            ):
                                raise _error(
                                    "missing_dependency", 422, "Referenced asset is unavailable."
                                )
                        now = utc_now()
                        if session is None:
                            sync.insert_session(
                                conn,
                                dict(
                                    id=payload.session_id,
                                    sample_id=payload.sample_id,
                                    device_id=principal.device_id,
                                    capture_source=payload.capture_source,
                                    operator_user_id=None,
                                    created_by_user_id=None,
                                    created_by_device_id=principal.device_id,
                                    started_at=payload.session_started_at,
                                    notes=None,
                                    created_at=now,
                                ),
                            )
                        sync.insert_pair(
                            conn,
                            dict(
                                id=payload.image_pair_id,
                                session_id=payload.session_id,
                                frame_index=payload.frame_index,
                                rgb_sha256=payload.rgb_sha256,
                                nir_sha256=payload.nir_sha256,
                                width_px=rgb.width_px,
                                height_px=rgb.height_px,
                                captured_at=payload.captured_at,
                                pairing_method=payload.pairing_method,
                                camera_telemetry_json=payload.camera_telemetry,
                                qc_status=qc.status,
                                qc_report_json=qc.report,
                                source_manifest_sha256=None,
                                ingested_via="edge_sync",
                                ingested_by_user_id=None,
                                ingested_by_device_id=principal.device_id,
                                created_at=now,
                            ),
                        )
                        receipt_id = uuid4()
                        sync.insert_inbox(
                            conn,
                            dict(
                                id=receipt_id,
                                device_id=principal.device_id,
                                idempotency_key=body.idempotency_key,
                                payload_sha256=body.payload_sha256,
                                event_type=body.event_type,
                                image_pair_id=payload.image_pair_id,
                                run_id=None,
                                committed_at=now,
                            ),
                        )
                break
            except _NeedPrepare:
                # Leave the write transaction before probing blobs and running QC.
                prepared = self._prepare(payload)
        if expected is not None:
            self._quarantine(principal, body, expected)
            raise self._conflict_error(body.idempotency_key, expected, body.payload_sha256)
        with self.engine.begin() as conn:
            committed = sync.inbox(conn, principal.device_id, body.idempotency_key)
        return _receipt(committed, "committed"), False

    def conflicts(self, *, after: str | None, limit: int):
        if not 1 <= limit <= 1000:
            raise _error("validation_error", 422, "Request validation failed.")
        try:
            cursor = decode_cursor(after) if after else None
        except ValueError:
            raise _error("validation_error", 422, "Invalid pagination cursor.") from None
        with self.engine.begin() as conn:
            rows = sync.conflicts_page(conn, cursor, limit)
        page = rows[:limit]
        next_after = (
            encode_cursor(page[-1]["received_at"], page[-1]["id"]) if len(rows) > limit else None
        )
        return page, next_after
