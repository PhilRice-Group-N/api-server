"""SQL operations for edge sync receipts and conflict quarantine."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import select, tuple_
from sqlalchemy.engine import Connection

from app.models.capture import Asset, CaptureSession, ImagePair, Sample
from app.models.devices import SyncConflict, SyncInbox


def inbox(conn: Connection, device_id: UUID, key: str):
    return (
        conn.execute(
            select(SyncInbox.__table__).where(
                SyncInbox.device_id == device_id, SyncInbox.idempotency_key == key
            )
        )
        .mappings()
        .one_or_none()
    )


def conflict(conn: Connection, device_id: UUID, key: str, digest: str):
    return conn.execute(
        select(SyncConflict.id).where(
            SyncConflict.device_id == device_id,
            SyncConflict.idempotency_key == key,
            SyncConflict.received_payload_sha256 == digest,
            SyncConflict.resolution == "pending",
        )
    ).first()


def insert_inbox(conn: Connection, values: dict) -> None:
    conn.execute(SyncInbox.__table__.insert().values(**values))


def insert_conflict(conn: Connection, values: dict) -> None:
    conn.execute(SyncConflict.__table__.insert().values(**values))


def sample(conn: Connection, identifier: UUID):
    return conn.execute(
        select(Sample.id).where(Sample.id == identifier, Sample.archived_at.is_(None))
    ).first()


def session(conn: Connection, identifier: UUID):
    return (
        conn.execute(select(CaptureSession.__table__).where(CaptureSession.id == identifier))
        .mappings()
        .one_or_none()
    )


def pair(conn: Connection, identifier: UUID, session_id: UUID, frame_index: int):
    return (
        conn.execute(
            select(ImagePair.__table__).where(
                (ImagePair.id == identifier)
                | ((ImagePair.session_id == session_id) & (ImagePair.frame_index == frame_index))
            )
        )
        .mappings()
        .first()
    )


def asset(conn: Connection, digest: str):
    return (
        conn.execute(select(Asset.__table__).where(Asset.sha256 == digest)).mappings().one_or_none()
    )


def insert_session(conn: Connection, values: dict) -> None:
    conn.execute(CaptureSession.__table__.insert().values(**values))


def insert_pair(conn: Connection, values: dict) -> None:
    conn.execute(ImagePair.__table__.insert().values(**values))


def conflicts_page(conn: Connection, after: tuple[datetime, UUID] | None, limit: int):
    query = select(
        SyncConflict.id,
        SyncConflict.device_id,
        SyncConflict.idempotency_key,
        SyncConflict.expected_payload_sha256,
        SyncConflict.received_payload_sha256,
        SyncConflict.received_at,
        SyncConflict.resolution,
    )
    if after is not None:
        query = query.where(tuple_(SyncConflict.received_at, SyncConflict.id) > after)
    return (
        conn.execute(query.order_by(SyncConflict.received_at, SyncConflict.id).limit(limit + 1))
        .mappings()
        .all()
    )
