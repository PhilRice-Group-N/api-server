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
from app.core_adapter import FixtureCaptureQc, GrainvisionCoreCaptureQc
from app.db.capture import CaptureUnitOfWorkFactory
from app.db.engine import create_db_engine
from app.db.identity import DatabaseUnitOfWorkFactory
from app.db.session import create_session_factory
from app.errors import register_error_handlers
from app.integrations.fake_auth_admin import FakeAuthAdmin
from app.integrations.supabase_auth_admin import SupabaseAuthAdmin
from app.routers.v1.analytics import router as analytics_router
from app.routers.v1.assets import router as assets_router
from app.routers.v1.auth import router as auth_router
from app.routers.v1.benchmarks import router as benchmarks_router
from app.routers.v1.cultivars import router as cultivars_router
from app.routers.v1.devices import router as devices_router
from app.routers.v1.edge import router as edge_router
from app.routers.v1.evaluation import evaluator_router, staff_router
from app.routers.v1.health import router as health_router
from app.routers.v1.pairs import router as pairs_router
from app.routers.v1.pending_accounts import router as pending_accounts_router
from app.routers.v1.runs import router as runs_router
from app.routers.v1.samples import router as samples_router
from app.routers.v1.sessions import router as sessions_router
from app.routers.v1.users import router as users_router
from app.security.auth import HumanTokenVerifier
from app.storage.local_fs import LocalFsBlobStore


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
    identity_uow_factory = DatabaseUnitOfWorkFactory(engine)
    session_factory = create_session_factory(engine)
    auth_admin = (
        SupabaseAuthAdmin.from_settings(cfg)
        if cfg.auth_admin_backend == "supabase"
        else FakeAuthAdmin(issuer=cfg.auth_issuer)
    )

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
    app.state.identity_uow_factory = identity_uow_factory
    app.state.capture_uow_factory = CaptureUnitOfWorkFactory(engine)
    app.state.blob_store = LocalFsBlobStore(cfg.blob_root, ready_cache_seconds=5.0)
    app.state.capture_qc_port = (
        GrainvisionCoreCaptureQc(cfg.capture_qc_max_concurrency)
        if cfg.capture_qc_engine == "grainvision_core"
        else FixtureCaptureQc()
    )
    app.state.auth_admin = auth_admin
    app.state.token_verifier = HumanTokenVerifier(
        issuer=cfg.auth_issuer,
        audience=cfg.auth_audience,
        jwks_url=cfg.auth_jwks_url,
        public_key_pem=cfg.auth_public_key.get_secret_value() if cfg.auth_public_key else None,
        algorithms=tuple(cfg.auth_allowed_algorithms),
        cache_ttl=cfg.auth_jwks_cache_ttl_seconds,
        stale_grace=cfg.auth_jwks_stale_grace_seconds,
        refresh_interval=cfg.auth_jwks_refresh_interval_seconds,
        leeway=cfg.auth_clock_skew_seconds,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH"],
        allow_headers=["Authorization", "Content-Type"],
        expose_headers=["X-Request-ID", "Retry-After", "Location"],
        max_age=600,
    )

    @app.middleware("http")
    async def assign_request_id(request: Request, call_next) -> Response:  # type: ignore[no-untyped-def]
        request_id = f"req_{uuid.uuid4().hex}"
        request.state.request_id = request_id
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        return response

    register_error_handlers(app)
    app.include_router(health_router)
    app.include_router(auth_router)
    app.include_router(users_router)
    app.include_router(pending_accounts_router)
    app.include_router(cultivars_router)
    app.include_router(devices_router)
    app.include_router(samples_router)
    app.include_router(sessions_router)
    app.include_router(pairs_router)
    app.include_router(runs_router)
    app.include_router(analytics_router)
    app.include_router(assets_router)
    app.include_router(benchmarks_router)
    app.include_router(edge_router)
    app.include_router(staff_router)
    app.include_router(evaluator_router)

    original_openapi = app.openapi

    def edge_openapi() -> dict:
        schema = original_openapi()
        for path, method in (
            ("/v1/edge/samples", "get"),
            ("/v1/edge/assets/{sha256}", "put"),
            ("/v1/edge/sync", "post"),
            ("/v1/edge/runs", "post"),
            ("/v1/edge/runs/{run_id}", "get"),
        ):
            schema["paths"][path][method]["security"] = [{"DeviceID": [], "DeviceToken": []}]
        return schema

    app.openapi = edge_openapi
    return app
