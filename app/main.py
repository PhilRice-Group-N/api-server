"""FastAPI application factory for GrainVision api-server."""

from __future__ import annotations

import logging
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import ValidationError

from app import __version__
from app.config import (
    Settings,
    SettingsValidationError,
    extract_safe_validation_diagnostics,
    format_settings_validation_error,
)
from app.db.engine import create_db_engine
from app.db.session import create_session_factory
from app.errors import register_error_handlers
from app.routers.v1.health import router as health_router


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI application."""
    if settings is not None:
        cfg = settings
    else:
        try:
            cfg = Settings()
        except ValidationError as exc:
            diagnostics = extract_safe_validation_diagnostics(exc)
            raise SettingsValidationError(
                format_settings_validation_error(exc),
                diagnostics=diagnostics,
            ) from None

    logging.basicConfig(level=getattr(logging, cfg.log_level, logging.INFO))

    engine = create_db_engine(cfg.database_url.get_secret_value())
    session_factory = create_session_factory(engine)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            engine.dispose()

    app = FastAPI(
        title="GrainVision API Server",
        version=__version__,
        debug=cfg.debug,
        lifespan=lifespan,
    )

    app.state.settings = cfg
    app.state.db_engine = engine
    app.state.session_factory = session_factory

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "X-Device-ID",
            "X-Device-Token",
            "X-Request-ID",
        ],
    )

    @app.middleware("http")
    async def assign_request_id(request: Request, call_next) -> Response:  # type: ignore[no-untyped-def]
        request_id = request.headers.get("X-Request-ID") or f"req_{uuid.uuid4().hex[:16]}"
        request.state.request_id = request_id
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        return response

    register_error_handlers(app)
    app.include_router(health_router)
    return app
