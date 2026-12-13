"""Provisional BE-M2-03 image pair ingestion and retrieval routes."""

from __future__ import annotations

import codecs
from contextlib import ExitStack
from dataclasses import dataclass, field
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, Security
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.security import HTTPBearer
from pydantic import ValidationError
from python_multipart import multipart as py_multipart
from python_multipart.exceptions import FormParserError
from python_multipart.multipart import parse_options_header

from app.domain.identity_contract import Principal
from app.errors import ErrorEnvelope, GrainVisionError, ServiceUnavailableError
from app.schemas.capture import (
    ImagePairPageResponse,
    ImagePairResponse,
    PairMetadataIn,
    image_pair_response,
)
from app.security.dependencies import require_roles
from app.services.assets import AssetService
from app.services.capture_registry import encode_cursor
from app.services.image_probe import ImageProbeError, SpooledUpload
from app.services.pair_ingest import PairIngestError, PairIngestService

bearer_scheme = HTTPBearer(auto_error=False)
router = APIRouter(
    prefix="/v1",
    tags=["pairs"],
    dependencies=[Security(bearer_scheme)],
)

_can_use = require_roles("admin", "researcher", "operator")
_ALLOWED_FILE_PARTS = frozenset({"rgb", "nir", "manifest"})
_ALLOWED_FIELD_PARTS = frozenset({"metadata"})
_MAX_METADATA_PART_BYTES = 256 * 1024
_SPOOL_THRESHOLD_BYTES = 8 * 1024 * 1024

_PAIR_INGEST_OPENAPI: dict[str, Any] = {
    "requestBody": {
        "required": True,
        "content": {
            "multipart/form-data": {
                "schema": {
                    "type": "object",
                    "required": ["rgb", "metadata"],
                    "properties": {
                        "rgb": {"type": "string", "format": "binary"},
                        "nir": {"type": "string", "format": "binary"},
                        "manifest": {"type": "string", "format": "binary"},
                        "metadata": {
                            "type": "string",
                            "description": "Strict JSON string matching PairMetadataIn.",
                        },
                    },
                }
            }
        },
    }
}


def _service(request: Request) -> PairIngestService:
    factory = getattr(request.app.state, "capture_uow_factory", None)
    blob_store = getattr(request.app.state, "blob_store", None)
    qc_port = getattr(request.app.state, "capture_qc_port", None)
    settings = getattr(request.app.state, "settings", None)
    if factory is None or blob_store is None or qc_port is None or settings is None:
        raise ServiceUnavailableError(
            "Pair ingest service is not configured.",
            headers={"Retry-After": "30"},
        )
    asset_service = AssetService(factory, blob_store)
    return PairIngestService(
        factory,
        asset_service,
        qc_port,
        max_upload_bytes=settings.max_upload_bytes,
        max_image_pixels=settings.max_image_pixels,
        identity_factory=getattr(request.app.state, "identity_uow_factory", None),
    )


def _raise_http(exc: PairIngestError) -> None:
    headers = {"Retry-After": "30"} if exc.status_code == 503 else None
    raise GrainVisionError(
        exc.message,
        error_code=exc.code,
        status_code=exc.status_code,
        details=exc.details,
        headers=headers,
    ) from None


def _raise_validation(loc: list[str | int], error_type: str, msg: str) -> None:
    raise GrainVisionError(
        "Request validation failed.",
        error_code="validation_error",
        status_code=422,
        details={"errors": [{"type": error_type, "loc": loc, "msg": msg}]},
    )


@dataclass(slots=True)
class _ActivePart:
    content_disposition: bytes = b""
    field_name: str = ""
    is_file: bool = False
    spool: Any = None
    hasher: Any = None
    byte_size: int = 0
    text_buf: bytearray = field(default_factory=bytearray)


async def _parse_bounded_multipart(
    request: Request,
    *,
    max_upload_bytes: int,
    stack: ExitStack,
) -> tuple[dict[str, SpooledUpload], str]:
    """Stream multipart parts directly into bounded SpooledTemporaryFile buffers."""
    import hashlib
    import tempfile

    content_type = request.headers.get("content-type", "")
    media_type_raw, params = parse_options_header(content_type)
    if media_type_raw.lower() != b"multipart/form-data":
        raise GrainVisionError(
            "Expected multipart/form-data request body.",
            error_code="unsupported_media_type",
            status_code=415,
        )
    boundary = params.get(b"boundary")
    if not boundary:
        _raise_validation(["body"], "value_error", "Missing multipart boundary.")

    raw_charset = params.get(b"charset", b"utf-8")
    charset_str = (
        raw_charset.decode("latin-1") if isinstance(raw_charset, bytes) else str(raw_charset)
    )
    try:
        charset = codecs.lookup(charset_str).name
    except LookupError:
        charset = "utf-8"

    files: dict[str, SpooledUpload] = {}
    fields: dict[str, str] = {}
    current = _ActivePart()
    header_name = bytearray()
    header_value = bytearray()

    def on_part_begin() -> None:
        nonlocal current
        current = _ActivePart()

    def on_header_field(data: bytes, start: int, end: int) -> None:
        header_name.extend(data[start:end])

    def on_header_value(data: bytes, start: int, end: int) -> None:
        header_value.extend(data[start:end])

    def on_header_end() -> None:
        if bytes(header_name).lower() == b"content-disposition":
            current.content_disposition = bytes(header_value)
        header_name.clear()
        header_value.clear()

    def on_headers_finished() -> None:
        _, options = parse_options_header(current.content_disposition)
        raw_name = options.get(b"name")
        if raw_name is None:
            _raise_validation(["body"], "value_error", "Multipart part is missing a name.")
        name = raw_name.decode(charset, errors="replace")
        is_file = b"filename" in options
        # Ignore filenames completely (never stored or inspected).
        if name in _ALLOWED_FILE_PARTS:
            if not is_file:
                _raise_validation(["body", name], "value_error", "Expected a file upload part.")
            if name in files:
                _raise_validation(["body", name], "value_error", "Duplicate upload part.")
            spool = stack.enter_context(
                tempfile.SpooledTemporaryFile(max_size=_SPOOL_THRESHOLD_BYTES, mode="w+b")
            )
            current.field_name = name
            current.is_file = True
            current.spool = spool
            current.hasher = hashlib.sha256()
        elif name in _ALLOWED_FIELD_PARTS:
            if is_file:
                _raise_validation(
                    ["body", name], "value_error", "Expected a form field, not a file."
                )
            if name in fields:
                _raise_validation(["body", name], "value_error", "Duplicate form field.")
            current.field_name = name
            current.is_file = False
        else:
            _raise_validation(["body"], "extra_forbidden", "Unexpected multipart form part.")

    def on_part_data(data: bytes, start: int, end: int) -> None:
        chunk = data[start:end]
        if not chunk:
            return
        if current.is_file:
            current.byte_size += len(chunk)
            if current.byte_size > max_upload_bytes:
                raise ImageProbeError(
                    "payload_too_large",
                    413,
                    "Uploaded part exceeds maximum allowed byte size.",
                    {},
                )
            current.spool.write(chunk)
            current.hasher.update(chunk)
        else:
            if len(current.text_buf) + len(chunk) > _MAX_METADATA_PART_BYTES:
                raise ImageProbeError(
                    "payload_too_large",
                    413,
                    "Metadata part exceeds maximum allowed byte size.",
                    {},
                )
            current.text_buf.extend(chunk)

    def on_part_end() -> None:
        if current.is_file:
            current.spool.seek(0)
            files[current.field_name] = SpooledUpload(
                spool=current.spool,
                sha256=current.hasher.hexdigest(),
                byte_size=current.byte_size,
            )
        else:
            try:
                fields[current.field_name] = current.text_buf.decode(charset)
            except UnicodeDecodeError:
                _raise_validation(["body", "metadata"], "value_error", "Malformed UTF-8 metadata.")

    callbacks = {
        "on_part_begin": on_part_begin,
        "on_part_data": on_part_data,
        "on_part_end": on_part_end,
        "on_header_field": on_header_field,
        "on_header_value": on_header_value,
        "on_header_end": on_header_end,
        "on_headers_finished": on_headers_finished,
    }
    parser = py_multipart.MultipartParser(boundary, callbacks)
    try:
        async for chunk in request.stream():
            if chunk:
                parser.write(chunk)
        parser.finalize()
    except ImageProbeError as exc:
        raise GrainVisionError(
            exc.message,
            error_code=exc.code,
            status_code=exc.status_code,
            details=exc.details,
        ) from None
    except FormParserError:
        _raise_validation(["body"], "value_error", "Malformed multipart form data.")

    if "rgb" not in files:
        _raise_validation(["body", "rgb"], "missing", "Field required")
    if "metadata" not in fields:
        _raise_validation(["body", "metadata"], "missing", "Field required")
    return files, fields["metadata"]


def _validate_metadata_json(raw_metadata: str) -> PairMetadataIn:
    try:
        return PairMetadataIn.model_validate_json(raw_metadata)
    except ValidationError as exc:
        errors = []
        for err in exc.errors():
            loc = ["body", "metadata", *err.get("loc", ())]
            errors.append({**err, "loc": tuple(loc)})
        raise RequestValidationError(errors) from None


@router.post(
    "/sessions/{session_id}/pairs",
    response_model=ImagePairResponse,
    status_code=201,
    openapi_extra=_PAIR_INGEST_OPENAPI,
)
async def ingest_pair(
    session_id: UUID,
    request: Request,
    response: Response,
    service: Annotated[PairIngestService, Depends(_service)],
    principal: Annotated[Principal, Depends(_can_use)],
) -> ImagePairResponse:
    """Ingest or replay an RGB/NIR image pair into an existing capture session."""
    max_upload_bytes = request.app.state.settings.max_upload_bytes
    with ExitStack() as stack:
        files, raw_metadata = await _parse_bounded_multipart(
            request,
            max_upload_bytes=max_upload_bytes,
            stack=stack,
        )
        metadata = _validate_metadata_json(raw_metadata)
        rgb_up = files["rgb"]
        nir_up = files.get("nir")
        manifest_up = files.get("manifest")

        try:
            record, replayed = await run_in_threadpool(
                service.ingest,
                principal,
                session_id,
                metadata=metadata,
                rgb_source=rgb_up.rewind(),
                nir_source=nir_up.rewind() if nir_up is not None else None,
                manifest_source=manifest_up.rewind() if manifest_up is not None else None,
                request_id=getattr(request.state, "request_id", None),
            )
        except PairIngestError as exc:
            _raise_http(exc)

    if replayed:
        response.status_code = 200
    return image_pair_response(record)


@router.get(
    "/sessions/{session_id}/pairs",
    response_model=ImagePairPageResponse,
    responses={
        401: {"model": ErrorEnvelope, "description": "Missing or invalid bearer token."},
        403: {"model": ErrorEnvelope, "description": "Role or session ownership not permitted."},
        404: {"model": ErrorEnvelope, "description": "Session was not found."},
        422: {"model": ErrorEnvelope, "description": "Invalid UUID, cursor or limit."},
        503: {"model": ErrorEnvelope, "description": "Storage unavailable."},
    },
)
def list_session_pairs(
    session_id: UUID,
    request: Request,
    service: Annotated[PairIngestService, Depends(_service)],
    principal: Annotated[Principal, Depends(_can_use)],
    after: str | None = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
) -> ImagePairPageResponse:
    """List committed image pairs belonging to a capture session."""
    try:
        page = service.list_for_session(
            principal,
            session_id,
            after=after,
            limit=limit,
            request_id=getattr(request.state, "request_id", None),
        )
    except PairIngestError as exc:
        _raise_http(exc)
    return ImagePairPageResponse(
        items=[image_pair_response(item) for item in page.items],
        next_after=encode_cursor(*page.next_after) if page.next_after else None,
    )


@router.get("/image-pairs/{pair_id}", response_model=ImagePairResponse)
def get_pair(
    pair_id: UUID,
    request: Request,
    service: Annotated[PairIngestService, Depends(_service)],
    principal: Annotated[Principal, Depends(_can_use)],
) -> ImagePairResponse:
    """Retrieve a committed image pair record."""
    try:
        record = service.get(
            principal,
            pair_id,
            request_id=getattr(request.state, "request_id", None),
        )
    except PairIngestError as exc:
        _raise_http(exc)
    return image_pair_response(record)
