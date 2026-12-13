"""Image pair ingestion, server-side probe, replay provenance, and Capture QC orchestration."""

from __future__ import annotations

import logging
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import BinaryIO, Protocol
from uuid import UUID, uuid4

from app.core_adapter.capture_qc import CaptureQcPort, CaptureQcUnavailable
from app.db.utc import utc_now
from app.domain.capture_contract import (
    CaptureSessionRecord,
    CaptureUnitOfWorkFactoryPort,
    ImagePairRecord,
    Page,
    PairingMethod,
    PairPageQuery,
    UniquenessConflict,
    UserCreator,
)
from app.domain.identity_contract import AuditEventRecord, Principal, StorageUnavailable
from app.services.account_lifecycle import decode_cursor
from app.services.assets import SOURCE_MANIFEST_MEDIA_TYPE, AssetError, AssetService
from app.services.image_probe import (
    ImageProbeError,
    SpooledUpload,
    probe_spooled_image,
    stream_to_spool,
)

logger = logging.getLogger(__name__)


class PairMetadataInput(Protocol):
    frame_index: int
    captured_at: datetime | None
    pairing_method: PairingMethod
    camera_telemetry: dict[str, object] | None
    rgb_sha256: str | None
    nir_sha256: str | None
    source_manifest_sha256: str | None


@dataclass(slots=True)
class PairIngestError(Exception):
    """Typed service-layer pair ingestion failure mapped to canonical HTTP error envelopes."""

    code: str
    status_code: int
    message: str
    details: dict[str, object]


def _error(code: str, status: int, message: str, **details: object) -> PairIngestError:
    return PairIngestError(code, status, message, details)


def _database_error() -> PairIngestError:
    return _error("database_unavailable", 503, "The database is temporarily unavailable.")


def _forbidden_error() -> PairIngestError:
    return _error("forbidden", 403, "This action is not permitted.")


def _not_found_error(message: str) -> PairIngestError:
    return _error("not_found", 404, message)


def _immutable_error() -> PairIngestError:
    return _error("immutable_record", 409, "This image pair slot is immutable.")


def _best_effort_denial(
    identity_factory: object | None, creator: UserCreator, request_id: str | None
) -> None:
    if identity_factory is None:
        return
    try:
        event = AuditEventRecord(
            id=uuid4(),
            occurred_at=utc_now(),
            actor_type="user",
            actor_id=creator.user_id,
            action="authz.forbidden",
            entity_type=None,
            entity_id=None,
            outcome="denied",
            request_id=request_id,
            detail={},
        )
        with identity_factory.write() as scope:  # type: ignore[attr-defined]
            scope.audit.append(event)
            scope.commit()
    except Exception:
        logger.warning("Best-effort pair ownership denial audit failed")


def _can_access_session(principal: Principal, session: CaptureSessionRecord) -> bool:
    if principal.role in {"admin", "researcher"}:
        return True
    if principal.role == "operator":
        return principal.user_id in {session.created_by_user_id, session.operator_user_id}
    return False


class PairIngestService:
    """Ingest and read RGB/NIR image pairs with server-side validation and replay provenance."""

    def __init__(
        self,
        factory: CaptureUnitOfWorkFactoryPort,
        asset_service: AssetService,
        qc_port: CaptureQcPort,
        *,
        max_upload_bytes: int,
        max_image_pixels: int,
        identity_factory: object | None = None,
    ) -> None:
        self._factory = factory
        self._asset_service = asset_service
        self._qc_port = qc_port
        self._max_upload_bytes = max_upload_bytes
        self._max_image_pixels = max_image_pixels
        self._identity_factory = identity_factory

    def get(
        self,
        principal: Principal,
        pair_id: UUID,
        *,
        request_id: str | None = None,
    ) -> ImagePairRecord:
        try:
            with self._factory.read() as scope:
                pair = scope.pairs.get(pair_id)
                if pair is None:
                    raise _not_found_error("Image pair was not found.")
                session = scope.sessions.get(pair.session_id)
        except StorageUnavailable:
            raise _database_error() from None

        if session is None:
            raise _not_found_error("Image pair was not found.")
        if not _can_access_session(principal, session):
            _best_effort_denial(self._identity_factory, UserCreator(principal.user_id), request_id)
            raise _forbidden_error()
        return pair

    def list_for_session(
        self,
        principal: Principal,
        session_id: UUID,
        *,
        after: str | None = None,
        limit: int = 100,
        request_id: str | None = None,
    ) -> Page:
        if not 1 <= limit <= 1000:
            raise _error("validation_error", 422, "Request validation failed.")
        cursor = None
        if after is not None:
            try:
                cursor = decode_cursor(after)
            except ValueError:
                raise _error(
                    "validation_error",
                    422,
                    "Request validation failed.",
                    errors=[
                        {
                            "type": "value_error",
                            "loc": ["query", "after"],
                            "msg": "Invalid pagination cursor.",
                        }
                    ],
                ) from None
        try:
            with self._factory.read() as scope:
                session = scope.sessions.get(session_id)
                if session is not None and _can_access_session(principal, session):
                    return scope.pairs.page_for_session(
                        PairPageQuery(session_id=session_id, limit=limit, after=cursor)
                    )
        except StorageUnavailable:
            raise _database_error() from None

        if session is None:
            raise _not_found_error("Session was not found.")
        _best_effort_denial(self._identity_factory, UserCreator(principal.user_id), request_id)
        raise _forbidden_error()

    def _resolve_existing(
        self,
        existing: ImagePairRecord,
        principal: Principal,
        *,
        rgb_sha256: str,
        nir_sha256: str | None,
        manifest_sha256: str | None,
        request_id: str | None,
    ) -> tuple[ImagePairRecord, bool]:
        # Principal check first: another principal must not learn whether the slot
        # holds different content (403, never 409).
        if existing.ingested_by_user_id != principal.user_id:
            _best_effort_denial(self._identity_factory, UserCreator(principal.user_id), request_id)
            raise _forbidden_error()
        if (
            existing.rgb_sha256 != rgb_sha256
            or existing.nir_sha256 != nir_sha256
            or existing.source_manifest_sha256 != manifest_sha256
        ):
            raise _immutable_error()
        return existing, True

    def ingest(
        self,
        principal: Principal,
        session_id: UUID,
        *,
        metadata: PairMetadataInput,
        rgb_source: BinaryIO,
        nir_source: BinaryIO | None = None,
        manifest_source: BinaryIO | None = None,
        request_id: str | None = None,
    ) -> tuple[ImagePairRecord, bool]:
        try:
            with self._factory.read() as scope:
                session = scope.sessions.get(session_id)
                # Look up the frame only after the caller is authorized for the session.
                existing = (
                    scope.pairs.by_session_frame(session_id, metadata.frame_index)
                    if session is not None and _can_access_session(principal, session)
                    else None
                )
        except StorageUnavailable:
            raise _database_error() from None

        if session is None:
            raise _not_found_error("Session was not found.")
        if not _can_access_session(principal, session):
            _best_effort_denial(self._identity_factory, UserCreator(principal.user_id), request_id)
            raise _forbidden_error()

        is_replay_session = session.capture_source == "dataset_replay"
        if is_replay_session:
            if manifest_source is None or metadata.source_manifest_sha256 is None:
                raise _error(
                    "validation_error",
                    422,
                    "dataset_replay sessions require both manifest and source_manifest_sha256.",
                )
        else:
            if manifest_source is not None or metadata.source_manifest_sha256 is not None:
                raise _error(
                    "validation_error",
                    422,
                    "manifest and source_manifest_sha256 are only allowed "
                    "for dataset_replay sessions.",
                )

        if nir_source is None and metadata.nir_sha256 is not None:
            raise _error(
                "validation_error",
                422,
                "nir_sha256 must not be provided when nir file part is omitted.",
            )

        with ExitStack() as stack:
            try:
                rgb_upload = stack.enter_context(
                    stream_to_spool(rgb_source, max_upload_bytes=self._max_upload_bytes)
                )
                nir_upload: SpooledUpload | None = None
                if nir_source is not None:
                    nir_upload = stack.enter_context(
                        stream_to_spool(nir_source, max_upload_bytes=self._max_upload_bytes)
                    )
                manifest_upload: SpooledUpload | None = None
                if manifest_source is not None:
                    manifest_upload = stack.enter_context(
                        stream_to_spool(manifest_source, max_upload_bytes=self._max_upload_bytes)
                    )
            except ImageProbeError as exc:
                raise _error(exc.code, exc.status_code, exc.message, **exc.details) from None

            if manifest_upload is not None:
                if manifest_upload.byte_size == 0:
                    raise _error("validation_error", 422, "Manifest content must not be empty.")
                if manifest_upload.sha256 != metadata.source_manifest_sha256:
                    raise _error(
                        "validation_error",
                        422,
                        "Manifest content digest does not match source_manifest_sha256.",
                    )

            rgb_sha256 = rgb_upload.sha256
            nir_sha256 = nir_upload.sha256 if nir_upload is not None else None
            manifest_sha256 = manifest_upload.sha256 if manifest_upload is not None else None

            if metadata.rgb_sha256 is not None and rgb_sha256 != metadata.rgb_sha256:
                raise _error(
                    "asset_hash_mismatch",
                    422,
                    "Asset content digest does not match expected sha256.",
                )
            if (
                nir_upload is not None
                and metadata.nir_sha256 is not None
                and nir_sha256 != metadata.nir_sha256
            ):
                raise _error(
                    "asset_hash_mismatch",
                    422,
                    "Asset content digest does not match expected sha256.",
                )

            if existing is not None:
                return self._resolve_existing(
                    existing,
                    principal,
                    rgb_sha256=rgb_sha256,
                    nir_sha256=nir_sha256,
                    manifest_sha256=manifest_sha256,
                    request_id=request_id,
                )

            try:
                rgb_probe = probe_spooled_image(
                    rgb_upload,
                    role="rgb",
                    capture_source=session.capture_source,
                    max_image_pixels=self._max_image_pixels,
                )
                nir_probe = (
                    probe_spooled_image(
                        nir_upload,
                        role="nir",
                        capture_source=session.capture_source,
                        max_image_pixels=self._max_image_pixels,
                    )
                    if nir_upload is not None
                    else None
                )
            except ImageProbeError as exc:
                raise _error(exc.code, exc.status_code, exc.message, **exc.details) from None

            if nir_probe is not None and (
                nir_probe.width_px != rgb_probe.width_px
                or nir_probe.height_px != rgb_probe.height_px
            ):
                raise _error(
                    "pair_dimension_mismatch",
                    422,
                    "RGB and NIR image dimensions must match.",
                    rgb_dimensions=[rgb_probe.width_px, rgb_probe.height_px],
                    nir_dimensions=[nir_probe.width_px, nir_probe.height_px],
                )

            if nir_sha256 is not None and nir_sha256 == rgb_sha256:
                raise _error(
                    "validation_error",
                    422,
                    "RGB and NIR originals must have distinct content digests.",
                )

            try:
                qc_result = self._qc_port.evaluate(
                    rgb=rgb_probe,
                    nir=nir_probe,
                    capture_source=session.capture_source,
                    rgb_source=rgb_upload.rewind(),
                    nir_source=nir_upload.rewind() if nir_upload is not None else None,
                )
            except CaptureQcUnavailable:
                raise _error(
                    "capture_qc_unavailable", 503, "Capture QC is temporarily unavailable."
                ) from None

            try:
                self._asset_service.register(
                    rgb_upload.rewind(),
                    media_type=rgb_probe.media_type,
                    first_registered_role="rgb",
                    width_px=rgb_probe.width_px,
                    height_px=rgb_probe.height_px,
                    expected_sha256=metadata.rgb_sha256,
                )
                if nir_upload is not None and nir_probe is not None:
                    self._asset_service.register(
                        nir_upload.rewind(),
                        media_type=nir_probe.media_type,
                        first_registered_role="nir",
                        width_px=nir_probe.width_px,
                        height_px=nir_probe.height_px,
                        expected_sha256=metadata.nir_sha256,
                    )
                if manifest_upload is not None:
                    self._asset_service.register(
                        manifest_upload.rewind(),
                        media_type=SOURCE_MANIFEST_MEDIA_TYPE,
                        first_registered_role="source_manifest",
                        expected_sha256=metadata.source_manifest_sha256,
                    )
            except AssetError as exc:
                raise _error(exc.code, exc.status_code, exc.message, **exc.details) from None

        captured_at = (
            metadata.captured_at.astimezone(UTC) if metadata.captured_at is not None else None
        )
        record = ImagePairRecord(
            id=uuid4(),
            session_id=session_id,
            frame_index=metadata.frame_index,
            rgb_sha256=rgb_probe.sha256,
            nir_sha256=nir_probe.sha256 if nir_probe is not None else None,
            width_px=rgb_probe.width_px,
            height_px=rgb_probe.height_px,
            captured_at=captured_at,
            pairing_method=metadata.pairing_method,
            camera_telemetry_json=metadata.camera_telemetry,
            qc_status=qc_result.status,
            qc_report_json=qc_result.report,
            source_manifest_sha256=manifest_sha256,
            ingested_via="api_upload",
            ingested_by_user_id=principal.user_id,
            ingested_by_device_id=None,
            created_at=utc_now(),
        )

        try:
            with self._factory.write() as scope:
                raced_pre = scope.pairs.by_session_frame(session_id, metadata.frame_index)
                if raced_pre is not None:
                    result = self._resolve_existing(
                        raced_pre,
                        principal,
                        rgb_sha256=rgb_sha256,
                        nir_sha256=nir_sha256,
                        manifest_sha256=manifest_sha256,
                        request_id=request_id,
                    )
                    scope.commit()
                    return result
                scope.pairs.add(record)
                scope.commit()
                return record, False
        except UniquenessConflict as exc:
            if exc.field == "session_frame":
                try:
                    with self._factory.read() as scope:
                        raced = scope.pairs.by_session_frame(session_id, metadata.frame_index)
                except StorageUnavailable:
                    raise _database_error() from None
                if raced is not None:
                    return self._resolve_existing(
                        raced,
                        principal,
                        rgb_sha256=rgb_sha256,
                        nir_sha256=nir_sha256,
                        manifest_sha256=manifest_sha256,
                        request_id=request_id,
                    )
            raise
        except StorageUnavailable:
            raise _database_error() from None


__all__ = [
    "PairIngestError",
    "PairIngestService",
    "PairMetadataInput",
]
