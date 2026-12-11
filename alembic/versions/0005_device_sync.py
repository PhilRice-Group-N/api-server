# ruff: noqa: E501
"""Device credentials and durable sync receipt tables.

Revision ID: 0005_device_sync
Revises: 0004_results
"""

from __future__ import annotations

from pathlib import Path

import sqlalchemy as sa
from alembic.util import load_python_file

from alembic import op

revision = "0005_device_sync"
down_revision = "0004_results"
branch_labels = None
depends_on = None

TABLES = ("device_credentials", "sync_inbox", "sync_conflicts")


def upgrade() -> None:
    pg = op.get_context().dialect.name == "postgresql"
    schema = "gv" if pg else None
    prefix = "gv." if pg else ""
    stamp = sa.DateTime(timezone=True) if pg else sa.Text()

    def fk(table: str, column: str = "id") -> str:
        return f"{prefix}{table}.{column}"

    op.create_table(
        "device_credentials",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "device_id",
            sa.Uuid(),
            sa.ForeignKey(fk("devices"), ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("secret_hash", sa.Text(), nullable=False),
        sa.Column(
            "created_by_user_id",
            sa.Uuid(),
            sa.ForeignKey(fk("users"), ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("created_at", stamp, nullable=False),
        sa.Column("expires_at", stamp),
        sa.Column("revoked_at", stamp),
        schema=schema,
    )
    op.create_index(
        "ix_device_credentials_usable",
        "device_credentials",
        ["device_id"],
        unique=False,
        schema=schema,
        postgresql_where=sa.text("revoked_at IS NULL"),
        sqlite_where=sa.text("revoked_at IS NULL"),
    )
    op.create_table(
        "sync_inbox",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "device_id",
            sa.Uuid(),
            sa.ForeignKey(fk("devices"), ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("idempotency_key", sa.Text(), nullable=False),
        sa.Column("payload_sha256", sa.CHAR(64), nullable=False),
        sa.Column("event_type", sa.Text(), nullable=False),
        sa.Column(
            "image_pair_id", sa.Uuid(), sa.ForeignKey(fk("image_pairs"), ondelete="RESTRICT")
        ),
        sa.Column("run_id", sa.Uuid(), sa.ForeignKey(fk("analysis_runs"), ondelete="RESTRICT")),
        sa.Column("committed_at", stamp, nullable=False),
        sa.UniqueConstraint("device_id", "idempotency_key", name="uq_sync_inbox_device_key"),
        sa.CheckConstraint(
            "event_type IN ('capture_pair_upload','analysis_run_upload','calibration_profile_upload')",
            name="ck_sync_inbox_event_type",
        ),
        schema=schema,
    )
    for field in ("image_pair_id", "run_id"):
        op.create_index(
            f"uq_sync_inbox_{field}",
            "sync_inbox",
            [field],
            unique=True,
            schema=schema,
            postgresql_where=sa.text(f"{field} IS NOT NULL"),
            sqlite_where=sa.text(f"{field} IS NOT NULL"),
        )
    op.create_table(
        "sync_conflicts",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "device_id",
            sa.Uuid(),
            sa.ForeignKey(fk("devices"), ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("idempotency_key", sa.Text(), nullable=False),
        sa.Column("expected_payload_sha256", sa.CHAR(64), nullable=False),
        sa.Column("received_payload_sha256", sa.CHAR(64), nullable=False),
        sa.Column(
            "received_payload_asset_sha256",
            sa.CHAR(64),
            sa.ForeignKey(fk("assets", "sha256"), ondelete="RESTRICT"),
        ),
        sa.Column("received_at", stamp, nullable=False),
        sa.Column("resolution", sa.Text(), nullable=False, server_default="pending"),
        sa.Column(
            "resolved_by_user_id", sa.Uuid(), sa.ForeignKey(fk("users"), ondelete="RESTRICT")
        ),
        sa.Column("resolved_at", stamp),
        sa.CheckConstraint(
            "resolution IN ('pending','rejected','accepted_as_new_key')",
            name="ck_sync_conflicts_resolution",
        ),
        schema=schema,
    )
    immutable = {
        "device_credentials": (
            "id",
            "device_id",
            "secret_hash",
            "created_by_user_id",
            "created_at",
            "expires_at",
        ),
        "sync_conflicts": (
            "id",
            "device_id",
            "idempotency_key",
            "expected_payload_sha256",
            "received_payload_sha256",
            "received_payload_asset_sha256",
            "received_at",
        ),
    }
    if pg:
        helpers = load_python_file(str(Path(__file__).resolve().parents[1]), "helpers.py")
        op.execute(
            "CREATE FUNCTION gv.protect_device_retirement() RETURNS trigger LANGUAGE plpgsql AS $$ "
            "BEGIN IF (OLD.status = 'retired' AND NEW.status <> 'retired') "
            "OR (OLD.retired_at IS NOT NULL AND NEW.retired_at IS DISTINCT FROM OLD.retired_at) "
            "OR (NEW.status = 'retired' AND NEW.retired_at IS NULL) "
            "THEN RAISE EXCEPTION 'device retirement is one-way'; END IF; "
            "RETURN NEW; END $$"
        )
        op.execute(
            "CREATE TRIGGER devices_retire_once BEFORE UPDATE ON gv.devices "
            "FOR EACH ROW EXECUTE FUNCTION gv.protect_device_retirement()"
        )
        helpers.revoke_platform_roles(op, "FUNCTION gv.protect_device_retirement()")
        for table in TABLES:
            helpers.revoke_platform_roles(op, f"TABLE gv.{table}")
            op.execute(f"ALTER TABLE gv.{table} ENABLE ROW LEVEL SECURITY")
            op.execute(
                f"CREATE POLICY {table}_rt_select ON gv.{table} FOR SELECT TO gv_runtime USING (true)"
            )
            op.execute(
                f"CREATE POLICY {table}_rt_insert ON gv.{table} FOR INSERT TO gv_runtime WITH CHECK (true)"
            )
            op.execute(
                f"CREATE TRIGGER {table}_no_delete BEFORE DELETE ON gv.{table} FOR EACH ROW EXECUTE FUNCTION gv.refuse_identity_mutation()"
            )
            op.execute(
                f"CREATE TRIGGER {table}_no_truncate BEFORE TRUNCATE ON gv.{table} FOR EACH STATEMENT EXECUTE FUNCTION gv.refuse_identity_mutation()"
            )
        op.execute(
            "GRANT INSERT, UPDATE (status, retired_at, last_seen_at) ON gv.devices TO gv_runtime"
        )
        op.execute(
            "CREATE POLICY devices_rt_insert ON gv.devices FOR INSERT TO gv_runtime WITH CHECK (true)"
        )
        op.execute(
            "CREATE POLICY devices_rt_update ON gv.devices FOR UPDATE TO gv_runtime USING (true) WITH CHECK (true)"
        )
        grants = {
            "device_credentials": "SELECT, INSERT, UPDATE (revoked_at)",
            "sync_inbox": "SELECT, INSERT",
            "sync_conflicts": "SELECT, INSERT, UPDATE (resolution, resolved_by_user_id, resolved_at)",
        }
        for table, grant in grants.items():
            op.execute(f"GRANT {grant} ON gv.{table} TO gv_runtime")
        for table in ("device_credentials", "sync_conflicts"):
            op.execute(
                f"CREATE POLICY {table}_rt_update ON gv.{table} FOR UPDATE TO gv_runtime USING (true) WITH CHECK (true)"
            )
        for table, fields in immutable.items():
            comparison = " OR ".join(
                f"NEW.{field} IS DISTINCT FROM OLD.{field}" for field in fields
            )
            extra = (
                "OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL"
                if table == "device_credentials"
                else "OLD.resolution <> 'pending' OR NEW.resolution = 'pending' OR "
                "(NEW.resolved_by_user_id IS NULL OR NEW.resolved_at IS NULL)"
            )
            mutable = (
                "NEW.revoked_at IS DISTINCT FROM OLD.revoked_at"
                if table == "device_credentials"
                else "NEW.resolution IS DISTINCT FROM OLD.resolution OR "
                "NEW.resolved_by_user_id IS DISTINCT FROM OLD.resolved_by_user_id OR "
                "NEW.resolved_at IS DISTINCT FROM OLD.resolved_at"
            )
            op.execute(
                f"CREATE FUNCTION gv.protect_{table}_update() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN "
                f"IF {comparison} OR (({mutable}) AND ({extra})) THEN RAISE EXCEPTION '{table} immutable'; END IF; "
                "RETURN NEW; END $$"
            )
            op.execute(
                f"CREATE TRIGGER {table}_protect_update BEFORE UPDATE ON gv.{table} FOR EACH ROW EXECUTE FUNCTION gv.protect_{table}_update()"
            )
            helpers.revoke_platform_roles(op, f"FUNCTION gv.protect_{table}_update()")
        op.execute(
            "CREATE TRIGGER sync_inbox_no_update BEFORE UPDATE ON gv.sync_inbox FOR EACH ROW EXECUTE FUNCTION gv.refuse_identity_mutation()"
        )
    else:
        op.execute(
            "CREATE TRIGGER devices_retire_once BEFORE UPDATE ON devices "
            "WHEN (OLD.status = 'retired' AND NEW.status <> 'retired') "
            "OR (OLD.retired_at IS NOT NULL AND NEW.retired_at IS NOT OLD.retired_at) "
            "OR (NEW.status = 'retired' AND NEW.retired_at IS NULL) "
            "BEGIN SELECT RAISE(ABORT, 'device retirement is one-way'); END"
        )
        for table in TABLES:
            op.execute(
                f"CREATE TRIGGER {table}_no_delete BEFORE DELETE ON {table} BEGIN SELECT RAISE(ABORT, '{table} cannot be deleted'); END"
            )
        op.execute(
            "CREATE TRIGGER sync_inbox_no_update BEFORE UPDATE ON sync_inbox BEGIN SELECT RAISE(ABORT, 'sync_inbox is immutable'); END"
        )
        for table, fields in immutable.items():
            comparison = " OR ".join(f"NEW.{field} IS NOT OLD.{field}" for field in fields)
            extra = (
                "(NEW.revoked_at IS NOT OLD.revoked_at AND (OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL))"
                if table == "device_credentials"
                else "((NEW.resolution IS NOT OLD.resolution OR NEW.resolved_by_user_id IS NOT OLD.resolved_by_user_id OR NEW.resolved_at IS NOT OLD.resolved_at) "
                "AND (OLD.resolution <> 'pending' OR NEW.resolution = 'pending' OR NEW.resolved_by_user_id IS NULL OR NEW.resolved_at IS NULL))"
            )
            op.execute(
                f"CREATE TRIGGER {table}_protect_update BEFORE UPDATE ON {table} WHEN {comparison} OR {extra} "
                f"BEGIN SELECT RAISE(ABORT, '{table} immutable'); END"
            )


def downgrade() -> None:
    pg = op.get_context().dialect.name == "postgresql"
    if pg:
        op.execute("DROP TRIGGER devices_retire_once ON gv.devices")
        op.execute("DROP FUNCTION gv.protect_device_retirement()")
        op.execute("DROP POLICY devices_rt_update ON gv.devices")
        op.execute("DROP POLICY devices_rt_insert ON gv.devices")
        op.execute(
            "REVOKE INSERT, UPDATE (status, retired_at, last_seen_at) ON gv.devices FROM gv_runtime"
        )
    else:
        op.execute("DROP TRIGGER devices_retire_once")
    for table in reversed(TABLES):
        op.drop_table(table, schema="gv" if pg else None)
    if pg:
        for table in ("device_credentials", "sync_conflicts"):
            op.execute(f"DROP FUNCTION gv.protect_{table}_update()")
