"""Package L identity and audit mappings from data dictionary §7.A and §7.K."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    SmallInteger,
    Text,
    UniqueConstraint,
    Uuid,
    true,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from app.db.utc import UtcDateTime, utc_now


class IdentityBase(DeclarativeBase):
    metadata = MetaData(schema="gv")


class User(IdentityBase):
    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("auth_user_id", name="uq_users_auth_user_id"),
        UniqueConstraint("bootstrap_slot", name="uq_users_bootstrap_slot"),
        CheckConstraint(
            "length(display_name) BETWEEN 1 AND 120 AND display_name = trim(display_name)",
            name="ck_users_display_name",
        ),
        CheckConstraint(
            "role IN ('admin','researcher','operator','evaluator')", name="ck_users_role"
        ),
        CheckConstraint("is_active = (deactivated_at IS NULL)", name="ck_users_is_active"),
        CheckConstraint(
            "creation_source IN ('bootstrap','admin','recovery')", name="ck_users_creation_source"
        ),
        CheckConstraint("bootstrap_slot = 1", name="ck_users_bootstrap_slot"),
        CheckConstraint(
            "(bootstrap_slot IS NOT NULL) = (creation_source = 'bootstrap')",
            name="ck_users_bootstrap_source",
        ),
        CheckConstraint(
            "(created_by_user_id IS NULL) = (creation_source IN ('bootstrap','recovery'))",
            name="ck_users_creator_source",
        ),
        CheckConstraint(
            "created_by_user_id IS NULL OR created_by_user_id <> id",
            name="ck_users_creator_not_self",
        ),
        CheckConstraint("updated_at >= created_at", name="ck_users_updated_at"),
        CheckConstraint(
            "is_active = false OR deactivated_by_user_id IS NULL", name="ck_users_deactivator"
        ),
        CheckConstraint("version >= 1", name="ck_users_version"),
        Index("ix_users_role_active", "role", "is_active"),
        Index("ix_users_created_at_id", "created_at", "id"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    auth_user_id: Mapped[UUID] = mapped_column(Uuid)
    display_name: Mapped[str] = mapped_column(Text)
    role: Mapped[str] = mapped_column(Text)
    is_active: Mapped[bool] = mapped_column(Boolean, server_default=true())
    creation_source: Mapped[str] = mapped_column(Text)
    bootstrap_slot: Mapped[int | None] = mapped_column(SmallInteger)
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        Uuid, ForeignKey("gv.users.id", ondelete="RESTRICT")
    )
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)
    deactivated_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    deactivated_by_user_id: Mapped[UUID | None] = mapped_column(
        Uuid, ForeignKey("gv.users.id", ondelete="RESTRICT")
    )
    version: Mapped[int] = mapped_column(Integer, server_default="1")


class AuditEvent(IdentityBase):
    __tablename__ = "audit_events"
    __table_args__ = (
        CheckConstraint("actor_type IN ('user','device','system')", name="ck_audit_actor_type"),
        CheckConstraint("actor_type <> 'system' OR actor_id IS NULL", name="ck_audit_system_actor"),
        CheckConstraint("length(action) BETWEEN 3 AND 64", name="ck_audit_action_length"),
        CheckConstraint("(entity_type IS NULL) = (entity_id IS NULL)", name="ck_audit_entity"),
        CheckConstraint("outcome IN ('success','denied','error')", name="ck_audit_outcome"),
        Index("ix_audit_occurred_at", "occurred_at"),
        Index("ix_audit_entity", "entity_type", "entity_id"),
        Index("ix_audit_actor", "actor_type", "actor_id"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    occurred_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)
    actor_type: Mapped[str] = mapped_column(Text)
    actor_id: Mapped[UUID | None] = mapped_column(Uuid)
    action: Mapped[str] = mapped_column(Text)
    entity_type: Mapped[str | None] = mapped_column(Text)
    entity_id: Mapped[str | None] = mapped_column(Text)
    outcome: Mapped[str] = mapped_column(Text)
    request_id: Mapped[str | None] = mapped_column(Text)
    detail_json: Mapped[dict[str, object] | None] = mapped_column(
        JSON(none_as_null=True).with_variant(JSONB(none_as_null=True), "postgresql")
    )
