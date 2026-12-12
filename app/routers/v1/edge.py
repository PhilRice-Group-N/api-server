"""Provisional device edge sync and staff conflict inspection routes."""

from __future__ import annotations

import json
import tempfile
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Path, Query, Request, Response, Security
from fastapi.security import APIKeyHeader, HTTPBearer

from app.domain.identity_contract import DevicePrincipal
from app.errors import GrainVisionError, ServiceUnavailableError
from app.routers.v1.runs import submit_run_response
from app.schemas.capture import SamplePageResponse, sample_response
from app.schemas.edge import EdgeSyncRequest, SyncConflictItem, SyncConflictPage, SyncReceipt
from app.schemas.results import EdgeRunResponse, RunEnqueueRequest, RunEnqueueResponse
from app.security.dependencies import require_roles
from app.security.device_auth import device_principal
from app.services.assets import AssetError, AssetService
from app.services.capture_registry import CaptureError, SampleService, encode_cursor
from app.services.edge_sync import EdgeSyncService, SyncError
from app.services.image_probe import ImageProbeError, probe_spooled_image, stream_to_spool
from app.services.results import ResultReadError, ResultsService

router = APIRouter(tags=["edge"])
_staff = require_roles("admin", "researcher")
_device_headers = [
    Security(APIKeyHeader(name="X-Device-ID", scheme_name="DeviceID", auto_error=False)),
    Security(APIKeyHeader(name="X-Device-Token", scheme_name="DeviceToken", auto_error=False)),
]
_device_security = {"security": [{"DeviceID": [], "DeviceToken": []}]}


def _raise_error(exc: CaptureError | AssetError | ImageProbeError | SyncError) -> None:
    raise GrainVisionError(
        exc.message, error_code=exc.code, status_code=exc.status_code, details=exc.details
    ) from None


def _service(request: Request) -> EdgeSyncService:
    factory = getattr(request.app.state, "capture_uow_factory", None)
    store = getattr(request.app.state, "blob_store", None)
    qc = getattr(request.app.state, "capture_qc_port", None)
    if factory is None or store is None or qc is None:
        raise ServiceUnavailableError("Edge sync service is not configured.")
    settings = request.app.state.settings
    return EdgeSyncService(
        request.app.state.db_engine,
        store,
        AssetService(factory, store),
        qc,
        max_upload_bytes=settings.max_upload_bytes,
        max_image_pixels=settings.max_image_pixels,
        edge_run_qualifications=settings.edge_run_qualifications,
    )


@router.get(
    "/v1/edge/samples",
    response_model=SamplePageResponse,
    dependencies=_device_headers,
    openapi_extra=_device_security,
)
def edge_samples(
    request: Request,
    _device: Annotated[object, Depends(device_principal)],
    after: str | None = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
) -> SamplePageResponse:
    service = SampleService(request.app.state.capture_uow_factory)
    try:
        page = service.list(after=after, limit=limit)
    except CaptureError as exc:
        _raise_error(exc)
    return SamplePageResponse(
        items=[sample_response(item) for item in page.items],
        next_after=encode_cursor(*page.next_after) if page.next_after else None,
    )


@router.put(
    "/v1/edge/assets/{sha256}",
    status_code=201,
    dependencies=_device_headers,
    openapi_extra=_device_security,
)
async def edge_asset(
    sha256: Annotated[str, Path(pattern=r"^[0-9a-f]{64}$")],
    request: Request,
    response: Response,
    _device: Annotated[object, Depends(device_principal)],
    role: Literal["rgb", "nir"],
) -> dict[str, object]:
    content_type = request.headers.get("content-type", "").split(";", 1)[0].lower().strip()
    if not content_type.startswith("image/"):
        raise GrainVisionError(
            "Image content type required.", error_code="unsupported_media_type", status_code=415
        )
    settings = request.app.state.settings
    with tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024, mode="w+b") as raw:
        size = 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > settings.max_upload_bytes:
                raise GrainVisionError(
                    "Asset exceeds byte limit.", error_code="payload_too_large", status_code=413
                )
            raw.write(chunk)
        raw.seek(0)
        try:
            with stream_to_spool(raw, max_upload_bytes=settings.max_upload_bytes) as upload:
                if upload.sha256 != sha256:
                    raise GrainVisionError(
                        "Asset content digest does not match expected sha256.",
                        error_code="hash_mismatch",
                        status_code=422,
                    )
                probe = probe_spooled_image(
                    upload,
                    role=role,
                    capture_source="dataset_replay",
                    max_image_pixels=settings.max_image_pixels,
                )
                if probe.media_type != content_type:
                    raise GrainVisionError(
                        "Image media type does not match content.",
                        error_code="unsupported_media_type",
                        status_code=415,
                    )
                record, created = AssetService(
                    request.app.state.capture_uow_factory, request.app.state.blob_store
                ).register(
                    upload.rewind(),
                    media_type=probe.media_type,
                    first_registered_role=role,
                    width_px=probe.width_px,
                    height_px=probe.height_px,
                    expected_sha256=sha256,
                )
        except (ImageProbeError, AssetError) as exc:
            _raise_error(exc)
    if not created:
        response.status_code = 200
    return {
        "sha256": record.sha256,
        "byte_size": record.byte_size,
        "media_type": record.media_type,
        "width_px": record.width_px,
        "height_px": record.height_px,
    }


async def _strict_run_json(request: Request) -> None:
    """Reject ambiguous run JSON; async only to read the body, so the route itself stays sync."""
    ambiguous = False

    def unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
        nonlocal ambiguous
        value = dict(pairs)
        ambiguous = ambiguous or len(value) != len(pairs)
        return value

    def constant(value: str) -> float:
        nonlocal ambiguous
        ambiguous = True
        return float(value)

    try:
        document = json.loads(
            await request.body(), object_pairs_hook=unique_pairs, parse_constant=constant
        )
    except ValueError:
        return  # request validation reports malformed JSON
    if (
        ambiguous
        and isinstance(document, dict)
        and document.get("event_type") == "analysis_run_upload"
    ):
        raise GrainVisionError(
            "Run payload contains ambiguous or non-finite JSON.",
            error_code="invalid_run_json",
            status_code=422,
        )


@router.post(
    "/v1/edge/sync",
    response_model=SyncReceipt,
    status_code=201,
    dependencies=_device_headers,
    openapi_extra=_device_security,
)
def edge_sync(
    body: EdgeSyncRequest,
    request: Request,
    response: Response,
    principal: Annotated[object, Depends(device_principal)],
    _strict: Annotated[None, Depends(_strict_run_json)],
) -> SyncReceipt:
    try:
        receipt, replay = _service(request).submit(principal, body)
    except (SyncError, AssetError) as exc:
        _raise_error(exc)
    if replay:
        response.status_code = 200
    return receipt


@router.post(
    "/v1/edge/runs",
    response_model=RunEnqueueResponse,
    status_code=202,
    dependencies=_device_headers,
    openapi_extra=_device_security,
)
def edge_enqueue_run(
    body: RunEnqueueRequest,
    request: Request,
    principal: Annotated[DevicePrincipal, Depends(device_principal)],
) -> RunEnqueueResponse:
    return submit_run_response(body, request, principal, inference_location="hybrid_host_api")


@router.get(
    "/v1/edge/runs/{run_id}",
    response_model=EdgeRunResponse,
    dependencies=_device_headers,
    openapi_extra=_device_security,
)
def edge_get_run(
    run_id: UUID,
    request: Request,
    response: Response,
    principal: Annotated[DevicePrincipal, Depends(device_principal)],
    after: Annotated[int | None, Query(ge=0)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    projection: Literal["full", "summary"] = "full",
) -> EdgeRunResponse:
    response.headers["Cache-Control"] = "private, no-store"
    factory = getattr(request.app.state, "session_factory", None)
    if factory is None:
        raise ServiceUnavailableError("Result service is not configured.")
    try:
        return ResultsService(factory).edge_run(
            run_id, principal, after=after, limit=limit, projection=projection
        )
    except ResultReadError as exc:
        raise GrainVisionError(
            "Run result is unavailable.", error_code=exc.code, status_code=exc.status_code
        ) from None


@router.get(
    "/v1/sync-conflicts",
    response_model=SyncConflictPage,
    dependencies=[Security(HTTPBearer(auto_error=False))],
)
def sync_conflicts(
    request: Request,
    _principal: Annotated[object, Depends(_staff)],
    after: str | None = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
) -> SyncConflictPage:
    try:
        rows, next_after = _service(request).conflicts(after=after, limit=limit)
    except SyncError as exc:
        _raise_error(exc)
    return SyncConflictPage(items=[SyncConflictItem(**row) for row in rows], next_after=next_after)
