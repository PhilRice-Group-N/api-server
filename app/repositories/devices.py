"""Transactional SQL operations for device lifecycle and credential lookup."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import or_, select
from sqlalchemy.engine import Connection

from app.models.capture import Device
from app.models.devices import DeviceCredential
from app.models.identity import User


def device(conn: Connection, device_id: UUID, *, lock: bool = False):
    query = select(Device.__table__).where(Device.id == device_id)
    if lock and conn.dialect.name == "postgresql":
        query = query.with_for_update()
    return conn.execute(query).mappings().one_or_none()


def devices(conn: Connection):
    return (
        conn.execute(select(Device.__table__).order_by(Device.created_at, Device.id))
        .mappings()
        .all()
    )


def register(conn: Connection, values: dict) -> None:
    conn.execute(Device.__table__.insert().values(**values))


def retire(conn: Connection, device_id: UUID, now: datetime) -> None:
    conn.execute(
        Device.__table__.update()
        .where(Device.id == device_id)
        .values(status="retired", retired_at=now)
    )
    conn.execute(
        DeviceCredential.__table__.update()
        .where(DeviceCredential.device_id == device_id, DeviceCredential.revoked_at.is_(None))
        .values(revoked_at=now)
    )


def active_admin(conn: Connection, user_id: UUID) -> bool:
    return (
        conn.execute(
            select(User.id).where(
                User.id == user_id, User.role == "admin", User.is_active.is_(True)
            )
        ).first()
        is not None
    )


def credentials(conn: Connection, device_id: UUID):
    return (
        conn.execute(
            select(DeviceCredential.__table__)
            .where(DeviceCredential.device_id == device_id)
            .order_by(DeviceCredential.created_at, DeviceCredential.id)
        )
        .mappings()
        .all()
    )


def usable_credentials(conn: Connection, device_id: UUID, now: datetime):
    return (
        conn.execute(
            select(DeviceCredential.__table__).where(
                DeviceCredential.device_id == device_id,
                DeviceCredential.revoked_at.is_(None),
                or_(DeviceCredential.expires_at.is_(None), DeviceCredential.expires_at > now),
            )
        )
        .mappings()
        .all()
    )


def credential(conn: Connection, device_id: UUID, credential_id: UUID):
    return (
        conn.execute(
            select(DeviceCredential.__table__).where(
                DeviceCredential.device_id == device_id, DeviceCredential.id == credential_id
            )
        )
        .mappings()
        .one_or_none()
    )


def insert_credential(conn: Connection, values: dict) -> None:
    conn.execute(DeviceCredential.__table__.insert().values(**values))


def revoke_credential(conn: Connection, credential_id: UUID, now: datetime) -> None:
    conn.execute(
        DeviceCredential.__table__.update()
        .where(DeviceCredential.id == credential_id, DeviceCredential.revoked_at.is_(None))
        .values(revoked_at=now)
    )


def seen(conn: Connection, device_id: UUID, now: datetime, cutoff: datetime) -> None:
    conn.execute(
        Device.__table__.update()
        .where(
            Device.id == device_id, or_(Device.last_seen_at.is_(None), Device.last_seen_at < cutoff)
        )
        .values(last_seen_at=now)
    )
