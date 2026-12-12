"""FastAPI device header authentication for the session creator route."""

from __future__ import annotations

import re
from uuid import UUID

from fastapi import Request

from app.domain.identity_contract import DevicePrincipal, Principal
from app.errors import GrainVisionError
from app.security.dependencies import get_principal, require_roles
from app.services.device_credentials import DeviceCredentialService, DeviceError

_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}\Z")
_human_can_use = require_roles("admin", "researcher", "operator")


def _service(request: Request) -> DeviceCredentialService:
    pepper = request.app.state.settings.device_secret_pepper
    return DeviceCredentialService(
        request.app.state.db_engine, pepper.get_secret_value() if pepper else None
    )


def device_principal(request: Request) -> DevicePrincipal:
    service = _service(request)
    if not service.pepper:
        raise GrainVisionError(
            "Device authentication unavailable.",
            error_code="device_auth_unavailable",
            status_code=503,
        )
    claimed = request.headers.get("X-Device-ID")
    raw = request.headers.get("X-Device-Token")
    try:
        device_id = UUID(claimed) if claimed else None
    except ValueError:
        device_id = None
    reason = None
    if "Authorization" in request.headers:
        reason = "malformed"
    elif not claimed or not raw:
        reason = "missing"
    elif device_id is None or not _TOKEN.fullmatch(raw):
        reason = "malformed"
    if reason:
        service.auth_failed(reason, device_id, getattr(request.state, "request_id", None))
        raise GrainVisionError(
            "Device authentication failed.", error_code="device_unauthorized", status_code=401
        )
    try:
        principal = service.verify(device_id, raw, getattr(request.state, "request_id", None))
    except DeviceError as exc:
        raise GrainVisionError(
            exc.message, error_code=exc.code, status_code=exc.status_code
        ) from None
    request.state.device_principal = principal
    return principal


def session_creator(request: Request) -> Principal | DevicePrincipal:
    if any(name.lower().startswith("x-device-") for name in request.headers):
        return device_principal(request)
    principal = get_principal(request)
    return _human_can_use(request, principal)


device_principal.allowed_roles = frozenset({"device"})  # type: ignore[attr-defined]
session_creator.allowed_roles = frozenset({"admin", "researcher", "operator"})  # type: ignore[attr-defined]
