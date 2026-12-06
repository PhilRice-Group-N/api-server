"""M2 capture registry mappings; shares the identity metadata and schema."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    CHAR,
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    ForeignKey,
    Index,
    Integer,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.utc import UtcDateTime
from app.models.identity import IdentityBase


class Device(IdentityBase):
    __tablename__ = "devices"
    __table_args__ = (
        CheckConstraint(
            "hal_mode IN ('replay','legacy_pi','pi5_conveyor')", name="ck_devices_hal_mode"
        ),
        CheckConstraint("status IN ('active','retired')", name="ck_devices_status"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    display_name: Mapped[str] = mapped_column(Text)
    hardware_profile: Mapped[str] = mapped_column(Text)
    hal_mode: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(Text, server_default="active")
    registered_by_user_id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("gv.users.id", ondelete="RESTRICT")
    )
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)
    last_seen_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    retired_at: Mapped[datetime | None] = mapped_column(UtcDateTime)


class Cultivar(IdentityBase):
    __tablename__ = "cultivars"
    __table_args__ = (UniqueConstraint("nsic_code", name="uq_cultivars_nsic_code"),)

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    nsic_code: Mapped[str] = mapped_column(Text)
    common_name: Mapped[str | None] = mapped_column(Text)
    grain_type: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)


class Sample(IdentityBase):
    __tablename__ = "samples"
    __table_args__ = (
        UniqueConstraint("sample_code", name="uq_samples_sample_code"),
        CheckConstraint("is_pilot OR cultivar_id IS NOT NULL", name="ck_samples_pilot_cultivar"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    sample_code: Mapped[str] = mapped_column(Text)
    cultivar_id: Mapped[UUID | None] = mapped_column(
        Uuid, ForeignKey("gv.cultivars.id", ondelete="RESTRICT")
    )
    is_pilot: Mapped[bool] = mapped_column(
        Boolean(create_constraint=True, name="ck_samples_is_pilot")
    )
    provenance_note: Mapped[str | None] = mapped_column(Text)
    created_by_user_id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("gv.users.id", ondelete="RESTRICT")
    )
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)
    archived_at: Mapped[datetime | None] = mapped_column(UtcDateTime)


class Asset(IdentityBase):
    __tablename__ = "assets"
    __table_args__ = (
        CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name="ck_assets_sha256"),
        CheckConstraint("byte_size > 0", name="ck_assets_byte_size"),
        CheckConstraint("width_px > 0", name="ck_assets_width_px"),
        CheckConstraint("height_px > 0", name="ck_assets_height_px"),
        CheckConstraint(
            "storage_backend IN ('local_fs','supabase_storage')",
            name="ck_assets_storage_backend",
        ),
    )

    sha256: Mapped[str] = mapped_column(CHAR(64), primary_key=True)
    first_registered_role: Mapped[str] = mapped_column(Text)
    media_type: Mapped[str] = mapped_column(Text)
    byte_size: Mapped[int] = mapped_column(BigInteger)
    width_px: Mapped[int | None] = mapped_column(Integer)
    height_px: Mapped[int | None] = mapped_column(Integer)
    storage_backend: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)
    purged_at: Mapped[datetime | None] = mapped_column(UtcDateTime)


class CaptureSession(IdentityBase):
    __tablename__ = "capture_sessions"
    __table_args__ = (
        CheckConstraint(
            "capture_source IN ('dataset_replay','legacy_rpi_noir','pi5_conveyor_v2')",
            name="ck_capture_sessions_capture_source",
        ),
        CheckConstraint(
            "device_id IS NOT NULL OR capture_source = 'dataset_replay'",
            name="ck_capture_sessions_device_required",
        ),
        CheckConstraint(
            "(created_by_user_id IS NULL) <> (created_by_device_id IS NULL)",
            name="ck_capture_sessions_one_creator",
        ),
        CheckConstraint(
            "created_by_device_id IS NULL OR "
            "(device_id IS NOT NULL AND created_by_device_id = device_id)",
            name="ck_capture_sessions_device_creator",
        ),
        Index("ix_capture_sessions_sample_id", "sample_id"),
        Index("ix_capture_sessions_device_started", "device_id", "started_at"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    sample_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("gv.samples.id", ondelete="RESTRICT"))
    device_id: Mapped[UUID | None] = mapped_column(
        Uuid, ForeignKey("gv.devices.id", ondelete="RESTRICT")
    )
    capture_source: Mapped[str] = mapped_column(Text)
    operator_user_id: Mapped[UUID | None] = mapped_column(
        Uuid, ForeignKey("gv.users.id", ondelete="RESTRICT")
    )
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        Uuid, ForeignKey("gv.users.id", ondelete="RESTRICT")
    )
    created_by_device_id: Mapped[UUID | None] = mapped_column(
        Uuid, ForeignKey("gv.devices.id", ondelete="RESTRICT")
    )
    started_at: Mapped[datetime] = mapped_column(UtcDateTime)
    notes: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)


class ImagePair(IdentityBase):
    __tablename__ = "image_pairs"
    __table_args__ = (
        CheckConstraint("frame_index >= 0", name="ck_image_pairs_frame_index"),
        CheckConstraint("rgb_sha256 ~ '^[0-9a-f]{64}$'", name="ck_image_pairs_rgb_sha256"),
        CheckConstraint("nir_sha256 ~ '^[0-9a-f]{64}$'", name="ck_image_pairs_nir_sha256"),
        CheckConstraint(
            "source_manifest_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_image_pairs_source_manifest_sha256",
        ),
        CheckConstraint(
            "nir_sha256 IS NULL OR nir_sha256 <> rgb_sha256", name="ck_image_pairs_distinct_nir"
        ),
        CheckConstraint(
            "pairing_method IN ('sequential_capture','archival_timestamp_match','manual_pairing')",
            name="ck_image_pairs_pairing_method",
        ),
        CheckConstraint(
            "qc_status IN ('passed','flagged','failed')", name="ck_image_pairs_qc_status"
        ),
        CheckConstraint(
            "ingested_via IN ('api_upload','edge_sync')", name="ck_image_pairs_ingested_via"
        ),
        CheckConstraint(
            "(ingested_via = 'api_upload') = (ingested_by_user_id IS NOT NULL) "
            "AND (ingested_via = 'edge_sync') = (ingested_by_device_id IS NOT NULL)",
            name="ck_image_pairs_ingest_attribution",
        ),
        UniqueConstraint("session_id", "frame_index", name="uq_image_pairs_session_frame"),
        Index("ix_image_pairs_rgb_sha256", "rgb_sha256"),
        Index("ix_image_pairs_session_id", "session_id"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    session_id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("gv.capture_sessions.id", ondelete="RESTRICT")
    )
    frame_index: Mapped[int] = mapped_column(Integer)
    rgb_sha256: Mapped[str] = mapped_column(
        CHAR(64), ForeignKey("gv.assets.sha256", ondelete="RESTRICT")
    )
    nir_sha256: Mapped[str | None] = mapped_column(
        CHAR(64), ForeignKey("gv.assets.sha256", ondelete="RESTRICT")
    )
    width_px: Mapped[int] = mapped_column(Integer)
    height_px: Mapped[int] = mapped_column(Integer)
    captured_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    pairing_method: Mapped[str] = mapped_column(Text)
    camera_telemetry_json: Mapped[dict[str, object] | None] = mapped_column(
        JSON(none_as_null=True).with_variant(JSONB(none_as_null=True), "postgresql")
    )
    qc_status: Mapped[str] = mapped_column(Text)
    qc_report_json: Mapped[dict[str, object] | None] = mapped_column(
        JSON(none_as_null=True).with_variant(JSONB(none_as_null=True), "postgresql")
    )
    source_manifest_sha256: Mapped[str | None] = mapped_column(
        CHAR(64), ForeignKey("gv.assets.sha256", ondelete="RESTRICT")
    )
    ingested_via: Mapped[str] = mapped_column(Text)
    ingested_by_user_id: Mapped[UUID | None] = mapped_column(
        Uuid, ForeignKey("gv.users.id", ondelete="RESTRICT")
    )
    ingested_by_device_id: Mapped[UUID | None] = mapped_column(
        Uuid, ForeignKey("gv.devices.id", ondelete="RESTRICT")
    )
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)
