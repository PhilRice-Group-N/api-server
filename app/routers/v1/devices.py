"""Human-only device administration and metadata routes."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request, Security
from fastapi.security import HTTPBearer

from app.domain.identity_contract import Principal
from app.errors import GrainVisionError
from app.schemas.devices import (
    CreateDeviceRequest,
    CredentialMetadata,
    DeviceResponse,
    credential_metadata,
    device_response,
)
from app.security.dependencies import require_roles
from app.services.device_credentials import DeviceCredentialService, DeviceError

router = APIRouter(
    prefix="/v1/devices", tags=["devices"], dependencies=[Security(HTTPBearer(auto_error=False))]
)
_read = require_roles("admin", "researcher", "operator")
_admin = require_roles("admin")


def _service(request: Request) -> DeviceCredentialService:
    pepper = request.app.state.settings.device_secret_pepper
    return DeviceCredentialService(
        request.app.state.db_engine, pepper.get_secret_value() if pepper else None
    )


def _raise(exc: DeviceError):
    raise GrainVisionError(exc.message, error_code=exc.code, status_code=exc.status_code) from None


@router.post("", response_model=DeviceResponse, status_code=201)
def register_device(
    body: CreateDeviceRequest,
    service: Annotated[DeviceCredentialService, Depends(_service)],
    principal: Annotated[Principal, Depends(_admin)],
) -> DeviceResponse:
    try:
        return device_response(
            service.register(
                principal.user_id, body.display_name, body.hardware_profile, body.hal_mode
            )
        )
    except DeviceError as exc:
        _raise(exc)


@router.get("", response_model=list[DeviceResponse])
def list_devices(
    service: Annotated[DeviceCredentialService, Depends(_service)],
    _principal: Annotated[Principal, Depends(_read)],
) -> list[DeviceResponse]:
    return [device_response(row) for row in service.list()]


@router.get("/{device_id}", response_model=DeviceResponse)
def get_device(
    device_id: UUID,
    service: Annotated[DeviceCredentialService, Depends(_service)],
    _principal: Annotated[Principal, Depends(_read)],
) -> DeviceResponse:
    try:
        return device_response(service.get(device_id))
    except DeviceError as exc:
        _raise(exc)


@router.post("/{device_id}/retire", response_model=DeviceResponse)
def retire_device(
    device_id: UUID,
    service: Annotated[DeviceCredentialService, Depends(_service)],
    principal: Annotated[Principal, Depends(_admin)],
) -> DeviceResponse:
    try:
        return device_response(service.retire(device_id, principal.user_id))
    except DeviceError as exc:
        _raise(exc)


@router.get("/{device_id}/credentials", response_model=list[CredentialMetadata])
def list_credentials(
    device_id: UUID,
    service: Annotated[DeviceCredentialService, Depends(_service)],
    _principal: Annotated[Principal, Depends(_admin)],
) -> list[CredentialMetadata]:
    try:
        return [credential_metadata(row) for row in service.credentials(device_id)]
    except DeviceError as exc:
        _raise(exc)


@router.delete("/{device_id}/credentials/{credential_id}", status_code=204)
def revoke_credential(
    device_id: UUID,
    credential_id: UUID,
    service: Annotated[DeviceCredentialService, Depends(_service)],
    principal: Annotated[Principal, Depends(_admin)],
) -> None:
    try:
        service.revoke(device_id, credential_id, principal.user_id)
    except DeviceError as exc:
        _raise(exc)
