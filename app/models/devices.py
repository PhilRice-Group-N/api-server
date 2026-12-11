"""Device credential and sync receipt mappings."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import CHAR, CheckConstraint, ForeignKey, Index, Text, UniqueConstraint, Uuid, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.utc import UtcDateTime
from app.models.identity import IdentityBase


class DeviceCredential(IdentityBase):
    __tablename__ = "device_credentials"
    __table_args__ = (
        Index(
            "ix_device_credentials_usable",
            "device_id",
            postgresql_where=text("revoked_at IS NULL"),
            sqlite_where=text("revoked_at IS NULL"),
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    device_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("gv.devices.id", ondelete="RESTRICT"))
    secret_hash: Mapped[str] = mapped_column(Text)
    created_by_user_id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("gv.users.id", ondelete="RESTRICT")
    )
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)
    expires_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    revoked_at: Mapped[datetime | None] = mapped_column(UtcDateTime)


class SyncInbox(IdentityBase):
    __tablename__ = "sync_inbox"
    __table_args__ = (
        UniqueConstraint("device_id", "idempotency_key", name="uq_sync_inbox_device_key"),
        CheckConstraint(
            "event_type IN ('capture_pair_upload','analysis_run_upload',"
            "'calibration_profile_upload')",
            name="ck_sync_inbox_event_type",
        ),
        Index(
            "uq_sync_inbox_image_pair_id",
            "image_pair_id",
            unique=True,
            postgresql_where=text("image_pair_id IS NOT NULL"),
            sqlite_where=text("image_pair_id IS NOT NULL"),
        ),
        Index(
            "uq_sync_inbox_run_id",
            "run_id",
            unique=True,
            postgresql_where=text("run_id IS NOT NULL"),
            sqlite_where=text("run_id IS NOT NULL"),
        ),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    device_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("gv.devices.id", ondelete="RESTRICT"))
    idempotency_key: Mapped[str] = mapped_column(Text)
    payload_sha256: Mapped[str] = mapped_column(CHAR(64))
    event_type: Mapped[str] = mapped_column(Text)
    image_pair_id: Mapped[UUID | None] = mapped_column(
        Uuid, ForeignKey("gv.image_pairs.id", ondelete="RESTRICT")
    )
    run_id: Mapped[UUID | None] = mapped_column(
        Uuid, ForeignKey("gv.analysis_runs.id", ondelete="RESTRICT")
    )
    committed_at: Mapped[datetime] = mapped_column(UtcDateTime)


class SyncConflict(IdentityBase):
    __tablename__ = "sync_conflicts"
    __table_args__ = (
        CheckConstraint(
            "resolution IN ('pending','rejected','accepted_as_new_key')",
            name="ck_sync_conflicts_resolution",
        ),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    device_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("gv.devices.id", ondelete="RESTRICT"))
    idempotency_key: Mapped[str] = mapped_column(Text)
    expected_payload_sha256: Mapped[str] = mapped_column(CHAR(64))
    received_payload_sha256: Mapped[str] = mapped_column(CHAR(64))
    received_payload_asset_sha256: Mapped[str | None] = mapped_column(
        CHAR(64), ForeignKey("gv.assets.sha256", ondelete="RESTRICT")
    )
    received_at: Mapped[datetime] = mapped_column(UtcDateTime)
    resolution: Mapped[str] = mapped_column(Text, server_default="pending")
    resolved_by_user_id: Mapped[UUID | None] = mapped_column(
        Uuid, ForeignKey("gv.users.id", ondelete="RESTRICT")
    )
    resolved_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
