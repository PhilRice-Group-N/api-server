"""Protected staff image asset read route (BE-M2-02 Tier B)."""

from __future__ import annotations

import itertools
from collections.abc import Callable, Iterator
from typing import Annotated

from fastapi import APIRouter, Depends, Path, Request, Security
from fastapi.responses import StreamingResponse
from fastapi.security import HTTPBearer
from starlette.types import Receive, Scope, Send

from app.domain.identity_contract import Principal
from app.errors import GrainVisionError, ServiceUnavailableError
from app.security.dependencies import require_roles
from app.services.assets import AssetError, AssetService

bearer_scheme = HTTPBearer(auto_error=False)
router = APIRouter(
    prefix="/v1/assets",
    tags=["assets"],
    dependencies=[Security(bearer_scheme)],
)

_can_read = require_roles("admin", "researcher", "operator")


class _ClosingStreamingResponse(StreamingResponse):
    """StreamingResponse guaranteeing close callback execution on disconnect or abort."""

    def __init__(
        self,
        content: Iterator[bytes],
        *,
        on_close: Callable[[], None],
        media_type: str,
        headers: dict[str, str],
    ) -> None:
        super().__init__(content, media_type=media_type, headers=headers)
        self._on_close = on_close

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            self._on_close()


def _service(request: Request) -> AssetService:
    factory = getattr(request.app.state, "capture_uow_factory", None)
    blob_store = getattr(request.app.state, "blob_store", None)
    if factory is None or blob_store is None:
        raise ServiceUnavailableError(
            "Asset service is not configured.",
            headers={"Retry-After": "30"},
        )
    return AssetService(factory, blob_store)


def _raise_http(exc: AssetError) -> None:
    headers = {"Retry-After": "30"} if exc.status_code == 503 else None
    raise GrainVisionError(
        exc.message,
        error_code=exc.code,
        status_code=exc.status_code,
        details=exc.details,
        headers=headers,
    ) from None


@router.get(
    "/{sha256}",
    response_class=StreamingResponse,
    responses={
        200: {
            "content": {"image/*": {}},
            "description": "Verified content-addressed image asset.",
        }
    },
)
def get_asset(
    sha256: Annotated[str, Path(pattern=r"^[0-9a-f]{64}$")],
    request: Request,
    _principal: Annotated[Principal, Depends(_can_read)],
) -> StreamingResponse:
    """Stream a verified content-addressed image asset to authorized staff."""
    service = _service(request)
    content = None
    try:
        content = service.open_image(sha256)
        chunks = content.iter_chunks()
        try:
            first = next(chunks)
        except StopIteration:
            raise GrainVisionError(
                "An unexpected storage error occurred.",
                error_code="internal_error",
                status_code=500,
            ) from None
        record = content.record
        return _ClosingStreamingResponse(
            itertools.chain([first], chunks),
            on_close=content.close,
            media_type=record.media_type,
            headers={
                "Content-Length": str(record.byte_size),
                "ETag": f'"{sha256}"',
                "Cache-Control": "private, no-store",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'none'; sandbox",
            },
        )
    except AssetError as exc:
        if content is not None:
            content.close()
        _raise_http(exc)
    except Exception:
        if content is not None:
            content.close()
        raise
