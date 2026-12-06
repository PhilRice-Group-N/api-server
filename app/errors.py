"""Domain exceptions and HTTP error envelope handlers."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from starlette.exceptions import HTTPException as StarletteHTTPException


class ErrorEnvelope(BaseModel):
    """Canonical GrainVision API error envelope."""

    error: str
    message: str
    request_id: str
    details: dict[str, Any] = Field(default_factory=dict)


class GrainVisionError(Exception):
    """Base domain error mapped cleanly to ErrorEnvelope."""

    status_code: int = status.HTTP_500_INTERNAL_SERVER_ERROR
    error_code: str = "internal_error"

    def __init__(
        self,
        message: str,
        *,
        error_code: str | None = None,
        status_code: int | None = None,
        details: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        if error_code is not None:
            self.error_code = error_code
        if status_code is not None:
            self.status_code = status_code
        self.details = details or {}
        self.headers = headers or {}


class BadRequestError(GrainVisionError):
    status_code = status.HTTP_400_BAD_REQUEST
    error_code = "bad_request"


class UnauthorizedError(GrainVisionError):
    status_code = status.HTTP_401_UNAUTHORIZED
    error_code = "not_authenticated"


class ForbiddenError(GrainVisionError):
    status_code = status.HTTP_403_FORBIDDEN
    error_code = "forbidden"


class NotFoundError(GrainVisionError):
    status_code = status.HTTP_404_NOT_FOUND
    error_code = "not_found"


class ConflictError(GrainVisionError):
    status_code = status.HTTP_409_CONFLICT
    error_code = "conflict"


class DatabaseUnavailableError(GrainVisionError):
    status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    error_code = "database_unavailable"


class ServiceUnavailableError(GrainVisionError):
    status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    error_code = "service_unavailable"


def _get_request_id(request: Request) -> str:
    return getattr(request.state, "request_id", "unknown")


def _safe_validation_message(err: Mapping[str, Any]) -> str:
    """Return a safe validation message without echoed discriminator tags.

    Convention: custom Pydantic validators must raise static or schema-derived messages
    and must never interpolate raw submitted input values into exception messages.
    """
    if err.get("type") == "union_tag_invalid":
        ctx = err.get("ctx")
        if isinstance(ctx, Mapping) and "discriminator" in ctx and "expected_tags" in ctx:
            return (
                f"Input tag found using {ctx['discriminator']} does not match any of the "
                f"expected tags: {ctx['expected_tags']}"
            )
        return "Input tag does not match any of the expected tags"
    return str(err.get("msg", ""))


def _safe_validation_errors(exc: RequestValidationError) -> list[dict[str, Any]]:
    """Field location, error type, and safe message only. Never input, ctx, or url (GV-A04)."""
    errors = []
    for err in exc.errors():
        error_type = str(err.get("type", "validation_error"))
        location = err.get("loc", ())
        if error_type == "json_invalid":
            errors.append({"type": error_type, "loc": ["body"], "msg": "Malformed JSON."})
            continue
        if error_type == "extra_forbidden":
            # The final segment comes from the request rather than the schema.
            location = location[:-1]
        errors.append(
            {
                "type": error_type,
                "loc": [p if isinstance(p, (str, int)) else str(p) for p in location],
                "msg": _safe_validation_message(err),
            }
        )
    return errors


def register_error_handlers(app: FastAPI) -> None:
    """Attach structured error handlers to the FastAPI application."""

    @app.exception_handler(GrainVisionError)
    async def handle_domain_error(request: Request, exc: GrainVisionError) -> JSONResponse:
        envelope = ErrorEnvelope(
            error=exc.error_code,
            message=exc.message,
            request_id=_get_request_id(request),
            details=exc.details,
        )
        return JSONResponse(
            status_code=exc.status_code,
            content=envelope.model_dump(),
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        envelope = ErrorEnvelope(
            error="validation_error",
            message="Request validation failed.",
            request_id=_get_request_id(request),
            details={"errors": _safe_validation_errors(exc)},
        )
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content=envelope.model_dump(),
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        code_map = {
            400: "bad_request",
            401: "not_authenticated",
            403: "forbidden",
            404: "not_found",
            405: "method_not_allowed",
            409: "conflict",
            413: "payload_too_large",
            415: "unsupported_media_type",
            503: "service_unavailable",
        }
        error_code = code_map.get(exc.status_code, f"http_{exc.status_code}")
        message = exc.detail if isinstance(exc.detail, str) else "Request could not be completed."
        envelope = ErrorEnvelope(
            error=error_code,
            message=message,
            request_id=_get_request_id(request),
            details={},
        )
        return JSONResponse(status_code=exc.status_code, content=envelope.model_dump())

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, _exc: Exception) -> JSONResponse:
        envelope = ErrorEnvelope(
            error="internal_error",
            message="An unexpected internal error occurred.",
            request_id=_get_request_id(request),
            details={},
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=envelope.model_dump(),
        )
