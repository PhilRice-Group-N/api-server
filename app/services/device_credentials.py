"""Device registration, credential lifecycle, and scoped verification."""

from __future__ import annotations

import base64
import hmac
import logging
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from uuid import UUID, uuid4

from sqlalchemy.engine import Engine

from app.domain.identity_contract import DevicePrincipal
from app.models.identity import AuditEvent
from app.repositories import devices as repo

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class DeviceError(Exception):
    code: str
    status_code: int
    message: str


def _fail(code: str, status: int, message: str) -> DeviceError:
    return DeviceError(code, status, message)


def _audit(
    conn,
    action: str,
    entity_id: UUID | None,
    actor_id: UUID | None,
    outcome: str = "success",
    detail: dict | None = None,
    request_id: str | None = None,
) -> None:
    conn.execute(
        AuditEvent.__table__.insert().values(
            id=uuid4(),
            occurred_at=datetime.now(UTC),
            actor_type="user" if actor_id else "device",
            actor_id=actor_id,
            action=action,
            entity_type="device" if entity_id else None,
            entity_id=str(entity_id) if entity_id else None,
            outcome=outcome,
            request_id=request_id,
            detail_json=detail or {},
        )
    )


class DeviceCredentialService:
    def __init__(self, engine: Engine, pepper: str | None = None) -> None:
        self.engine = engine
        self.pepper = pepper

    def register(self, actor_id: UUID, display_name: str, hardware_profile: str, hal_mode: str):
        now = datetime.now(UTC)
        identifier = uuid4()
        with self.engine.begin() as conn:
            repo.register(
                conn,
                dict(
                    id=identifier,
                    display_name=display_name,
                    hardware_profile=hardware_profile,
                    hal_mode=hal_mode,
                    status="active",
                    registered_by_user_id=actor_id,
                    created_at=now,
                    last_seen_at=None,
                    retired_at=None,
                ),
            )
            _audit(conn, "device.registered", identifier, actor_id)
            return repo.device(conn, identifier)

    def list(self):
        with self.engine.begin() as conn:
            return repo.devices(conn)

    def get(self, device_id: UUID):
        with self.engine.begin() as conn:
            row = repo.device(conn, device_id)
        if row is None:
            raise _fail("device_not_found", 404, "Device not found.")
        return row

    def retire(self, device_id: UUID, actor_id: UUID):
        now = datetime.now(UTC)
        with self.engine.begin() as conn:
            row = repo.device(conn, device_id, lock=True)
            if row is None:
                raise _fail("device_not_found", 404, "Device not found.")
            if row["status"] == "retired":
                raise _fail("device_retired", 409, "Device is retired.")
            for credential in repo.credentials(conn, device_id):
                if credential["revoked_at"] is None:
                    _audit(
                        conn,
                        "device.credential_revoked",
                        device_id,
                        actor_id,
                        detail={"credential_id": str(credential["id"]), "reason": "retirement"},
                    )
            repo.retire(conn, device_id, now)
            _audit(conn, "device.retired", device_id, actor_id)
            return repo.device(conn, device_id)

    def credentials(self, device_id: UUID):
        with self.engine.begin() as conn:
            if repo.device(conn, device_id) is None:
                raise _fail("device_not_found", 404, "Device not found.")
            return repo.credentials(conn, device_id)

    def _require_pepper(self) -> str:
        if not self.pepper:
            raise _fail("device_auth_unavailable", 503, "Device authentication unavailable.")
        return self.pepper

    def issue(
        self,
        device_id: UUID,
        actor_id: UUID,
        *,
        expires_in_days: int = 90,
        revoke_others: bool = False,
    ) -> tuple[UUID, str]:
        pepper = self._require_pepper()
        if not 1 <= expires_in_days <= 365:
            raise _fail("validation_error", 422, "Request validation failed.")
        now = datetime.now(UTC)
        token = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii").rstrip("=")
        digest = hmac.new(pepper.encode("utf-8"), token.encode("ascii"), sha256).hexdigest()
        identifier = uuid4()
        with self.engine.begin() as conn:
            row = repo.device(conn, device_id, lock=True)
            if row is None:
                raise _fail("device_not_found", 404, "Device not found.")
            if row["status"] != "active":
                raise _fail("device_retired", 409, "Device is retired.")
            if not repo.active_admin(conn, actor_id):
                raise _fail("forbidden", 403, "An active admin is required.")
            usable = repo.usable_credentials(conn, device_id, now)
            if not revoke_others and len(usable) >= 2:
                raise _fail("credential_limit_reached", 409, "Credential limit reached.")
            expires_at = now + timedelta(days=expires_in_days)
            repo.insert_credential(
                conn,
                dict(
                    id=identifier,
                    device_id=device_id,
                    secret_hash=digest,
                    created_by_user_id=actor_id,
                    created_at=now,
                    expires_at=expires_at,
                    revoked_at=None,
                ),
            )
            _audit(
                conn,
                "device.credential_issued",
                device_id,
                actor_id,
                detail={"credential_id": str(identifier), "expires_at": expires_at.isoformat()},
            )
            if revoke_others:
                for old in usable:
                    repo.revoke_credential(conn, old["id"], now)
                    _audit(
                        conn,
                        "device.credential_revoked",
                        device_id,
                        actor_id,
                        detail={"credential_id": str(old["id"]), "reason": "rotation"},
                    )
        return identifier, token

    def revoke(self, device_id: UUID, credential_id: UUID, actor_id: UUID):
        now = datetime.now(UTC)
        with self.engine.begin() as conn:
            repo.device(conn, device_id, lock=True)
            if not repo.active_admin(conn, actor_id):
                raise _fail("forbidden", 403, "An active admin is required.")
            row = repo.credential(conn, device_id, credential_id)
            if row is None:
                raise _fail("credential_not_found", 404, "Credential not found.")
            if row["revoked_at"] is not None:
                raise _fail("credential_already_revoked", 409, "Credential already revoked.")
            repo.revoke_credential(conn, credential_id, now)
            _audit(
                conn,
                "device.credential_revoked",
                device_id,
                actor_id,
                detail={"credential_id": str(credential_id), "reason": "admin"},
            )

    def auth_failed(self, reason: str, device_id: UUID | None, request_id: str | None = None):
        try:
            with self.engine.begin() as conn:
                _audit(
                    conn,
                    "device.auth_failed",
                    device_id,
                    None,
                    "denied",
                    {"reason": reason},
                    request_id,
                )
        except Exception:
            logger.warning("Best-effort device authentication audit failed")

    def verify(self, device_id: UUID, token: str, request_id: str | None = None) -> DevicePrincipal:
        pepper = self._require_pepper()
        digest = hmac.new(pepper.encode("utf-8"), token.encode("ascii"), sha256).hexdigest()
        now = datetime.now(UTC)
        reason = "invalid"
        matched = None
        with self.engine.begin() as conn:
            row = repo.device(conn, device_id)
            if row is None:
                reason = "unknown_device"
            elif row["status"] != "active":
                reason = "retired"
            else:
                for cred in repo.credentials(conn, device_id):
                    if hmac.compare_digest(cred["secret_hash"], digest):
                        if cred["revoked_at"] is not None:
                            reason = "revoked"
                        elif cred["expires_at"] is not None and cred["expires_at"] <= now:
                            reason = "expired"
                        else:
                            matched = cred["id"]
                        break
        if matched is None:
            self.auth_failed(reason, device_id, request_id)
            raise _fail("device_unauthorized", 401, "Device authentication failed.")
        try:
            with self.engine.begin() as conn:
                repo.seen(conn, device_id, now, now - timedelta(seconds=60))
        except Exception:
            logger.warning("Best-effort device last-seen update failed")
        return DevicePrincipal(device_id, matched)
