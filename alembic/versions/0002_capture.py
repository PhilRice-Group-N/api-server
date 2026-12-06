"""Create the M2 capture registry.

Revision ID: 0002_capture
Revises: 0001_identity
"""

from __future__ import annotations

from pathlib import Path

import sqlalchemy as sa
from alembic.util import load_python_file
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0002_capture"
down_revision = "0001_identity"
branch_labels = None
depends_on = None

_PROTECTED = ("devices", "samples", "assets", "capture_sessions", "image_pairs")


def _hash_check(column: str, name: str, *, postgres: bool) -> sa.CheckConstraint:
    expression = (
        f"{column} ~ '^[0-9a-f]{{64}}$'"
        if postgres
        else f"length({column}) = 64 AND {column} NOT GLOB '*[^0-9a-f]*'"
    )
    return sa.CheckConstraint(expression, name=name)


def _create_tables(schema: str | None) -> None:
    postgres = schema is not None
    timestamp = sa.DateTime(timezone=True) if postgres else sa.Text()
    document = postgresql.JSONB(none_as_null=True) if postgres else sa.JSON(none_as_null=True)

    def fk(table: str, column: str = "id") -> str:
        return f"{schema + '.' if schema else ''}{table}.{column}"

    op.create_table(
        "devices",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("display_name", sa.Text(), nullable=False),
        sa.Column("hardware_profile", sa.Text(), nullable=False),
        sa.Column("hal_mode", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False, server_default="active"),
        sa.Column(
            "registered_by_user_id",
            sa.Uuid(),
            sa.ForeignKey(fk("users"), ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("created_at", timestamp, nullable=False),
        sa.Column("last_seen_at", timestamp),
        sa.Column("retired_at", timestamp),
        sa.CheckConstraint(
            "hal_mode IN ('replay','legacy_pi','pi5_conveyor')", name="ck_devices_hal_mode"
        ),
        sa.CheckConstraint("status IN ('active','retired')", name="ck_devices_status"),
        schema=schema,
    )
    op.create_table(
        "cultivars",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("nsic_code", sa.Text(), nullable=False),
        sa.Column("common_name", sa.Text()),
        sa.Column("grain_type", sa.Text()),
        sa.Column("created_at", timestamp, nullable=False),
        sa.UniqueConstraint("nsic_code", name="uq_cultivars_nsic_code"),
        schema=schema,
    )
    op.create_table(
        "samples",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("sample_code", sa.Text(), nullable=False),
        sa.Column("cultivar_id", sa.Uuid(), sa.ForeignKey(fk("cultivars"), ondelete="RESTRICT")),
        sa.Column(
            "is_pilot",
            sa.Boolean(create_constraint=True, name="ck_samples_is_pilot"),
            nullable=False,
        ),
        sa.Column("provenance_note", sa.Text()),
        sa.Column(
            "created_by_user_id",
            sa.Uuid(),
            sa.ForeignKey(fk("users"), ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("created_at", timestamp, nullable=False),
        sa.Column("archived_at", timestamp),
        sa.UniqueConstraint("sample_code", name="uq_samples_sample_code"),
        sa.CheckConstraint("is_pilot OR cultivar_id IS NOT NULL", name="ck_samples_pilot_cultivar"),
        schema=schema,
    )
    op.create_table(
        "assets",
        sa.Column("sha256", sa.CHAR(64), primary_key=True),
        sa.Column("first_registered_role", sa.Text(), nullable=False),
        sa.Column("media_type", sa.Text(), nullable=False),
        sa.Column("byte_size", sa.BigInteger(), nullable=False),
        sa.Column("width_px", sa.Integer()),
        sa.Column("height_px", sa.Integer()),
        sa.Column("storage_backend", sa.Text(), nullable=False),
        sa.Column("created_at", timestamp, nullable=False),
        sa.Column("purged_at", timestamp),
        _hash_check("sha256", "ck_assets_sha256", postgres=postgres),
        sa.CheckConstraint("byte_size > 0", name="ck_assets_byte_size"),
        sa.CheckConstraint("width_px > 0", name="ck_assets_width_px"),
        sa.CheckConstraint("height_px > 0", name="ck_assets_height_px"),
        sa.CheckConstraint(
            "storage_backend IN ('local_fs','supabase_storage')", name="ck_assets_storage_backend"
        ),
        schema=schema,
    )
    op.create_table(
        "capture_sessions",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "sample_id",
            sa.Uuid(),
            sa.ForeignKey(fk("samples"), ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("device_id", sa.Uuid(), sa.ForeignKey(fk("devices"), ondelete="RESTRICT")),
        sa.Column("capture_source", sa.Text(), nullable=False),
        sa.Column("operator_user_id", sa.Uuid(), sa.ForeignKey(fk("users"), ondelete="RESTRICT")),
        sa.Column("created_by_user_id", sa.Uuid(), sa.ForeignKey(fk("users"), ondelete="RESTRICT")),
        sa.Column(
            "created_by_device_id", sa.Uuid(), sa.ForeignKey(fk("devices"), ondelete="RESTRICT")
        ),
        sa.Column("started_at", timestamp, nullable=False),
        sa.Column("notes", sa.Text()),
        sa.Column("created_at", timestamp, nullable=False),
        sa.CheckConstraint(
            "capture_source IN ('dataset_replay','legacy_rpi_noir','pi5_conveyor_v2')",
            name="ck_capture_sessions_capture_source",
        ),
        sa.CheckConstraint(
            "device_id IS NOT NULL OR capture_source = 'dataset_replay'",
            name="ck_capture_sessions_device_required",
        ),
        sa.CheckConstraint(
            "(created_by_user_id IS NULL) <> (created_by_device_id IS NULL)",
            name="ck_capture_sessions_one_creator",
        ),
        sa.CheckConstraint(
            "created_by_device_id IS NULL OR "
            "(device_id IS NOT NULL AND created_by_device_id = device_id)",
            name="ck_capture_sessions_device_creator",
        ),
        schema=schema,
    )
    op.create_index(
        "ix_capture_sessions_sample_id", "capture_sessions", ["sample_id"], schema=schema
    )
    op.create_index(
        "ix_capture_sessions_device_started",
        "capture_sessions",
        ["device_id", "started_at"],
        schema=schema,
    )
    op.create_table(
        "image_pairs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "session_id",
            sa.Uuid(),
            sa.ForeignKey(fk("capture_sessions"), ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("frame_index", sa.Integer(), nullable=False),
        sa.Column(
            "rgb_sha256",
            sa.CHAR(64),
            sa.ForeignKey(fk("assets", "sha256"), ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "nir_sha256", sa.CHAR(64), sa.ForeignKey(fk("assets", "sha256"), ondelete="RESTRICT")
        ),
        sa.Column("width_px", sa.Integer(), nullable=False),
        sa.Column("height_px", sa.Integer(), nullable=False),
        sa.Column("captured_at", timestamp),
        sa.Column("pairing_method", sa.Text(), nullable=False),
        sa.Column("camera_telemetry_json", document),
        sa.Column("qc_status", sa.Text(), nullable=False),
        sa.Column("qc_report_json", document),
        sa.Column(
            "source_manifest_sha256",
            sa.CHAR(64),
            sa.ForeignKey(fk("assets", "sha256"), ondelete="RESTRICT"),
        ),
        sa.Column("ingested_via", sa.Text(), nullable=False),
        sa.Column(
            "ingested_by_user_id", sa.Uuid(), sa.ForeignKey(fk("users"), ondelete="RESTRICT")
        ),
        sa.Column(
            "ingested_by_device_id", sa.Uuid(), sa.ForeignKey(fk("devices"), ondelete="RESTRICT")
        ),
        sa.Column("created_at", timestamp, nullable=False),
        sa.UniqueConstraint("session_id", "frame_index", name="uq_image_pairs_session_frame"),
        sa.CheckConstraint("frame_index >= 0", name="ck_image_pairs_frame_index"),
        _hash_check("rgb_sha256", "ck_image_pairs_rgb_sha256", postgres=postgres),
        _hash_check("nir_sha256", "ck_image_pairs_nir_sha256", postgres=postgres),
        _hash_check(
            "source_manifest_sha256", "ck_image_pairs_source_manifest_sha256", postgres=postgres
        ),
        sa.CheckConstraint(
            "nir_sha256 IS NULL OR nir_sha256 <> rgb_sha256", name="ck_image_pairs_distinct_nir"
        ),
        sa.CheckConstraint(
            "pairing_method IN ('sequential_capture','archival_timestamp_match','manual_pairing')",
            name="ck_image_pairs_pairing_method",
        ),
        sa.CheckConstraint(
            "qc_status IN ('passed','flagged','failed')", name="ck_image_pairs_qc_status"
        ),
        sa.CheckConstraint(
            "ingested_via IN ('api_upload','edge_sync')", name="ck_image_pairs_ingested_via"
        ),
        sa.CheckConstraint(
            "(ingested_via = 'api_upload') = (ingested_by_user_id IS NOT NULL) "
            "AND (ingested_via = 'edge_sync') = (ingested_by_device_id IS NOT NULL)",
            name="ck_image_pairs_ingest_attribution",
        ),
        schema=schema,
    )
    op.create_index("ix_image_pairs_rgb_sha256", "image_pairs", ["rgb_sha256"], schema=schema)
    op.create_index("ix_image_pairs_session_id", "image_pairs", ["session_id"], schema=schema)


def _postgres_protection() -> None:
    fields = {
        "devices": ("id", "registered_by_user_id", "created_at"),
        "samples": ("id", "sample_code", "is_pilot", "created_by_user_id", "created_at"),
        "assets": (
            "sha256",
            "first_registered_role",
            "media_type",
            "byte_size",
            "width_px",
            "height_px",
            "storage_backend",
            "created_at",
        ),
    }
    for table, immutable in fields.items():
        comparison = " OR ".join(f"NEW.{field} IS DISTINCT FROM OLD.{field}" for field in immutable)
        extra = ""
        if table == "samples":
            extra = """
            IF NEW.archived_at IS DISTINCT FROM OLD.archived_at
               AND (OLD.archived_at IS NOT NULL OR NEW.archived_at IS NULL) THEN
                RAISE EXCEPTION 'samples archived_at can be set once';
            END IF;
            IF NEW.cultivar_id IS DISTINCT FROM OLD.cultivar_id
               AND EXISTS (SELECT 1 FROM gv.capture_sessions WHERE sample_id = OLD.id) THEN
                RAISE EXCEPTION 'samples cultivar is immutable after capture';
            END IF;
            """
        elif table == "assets":
            extra = """
            IF NEW.purged_at IS DISTINCT FROM OLD.purged_at
               AND (OLD.purged_at IS NOT NULL OR NEW.purged_at IS NULL) THEN
                RAISE EXCEPTION 'assets purged_at can be set once';
            END IF;
            """
        op.execute(
            f"""
            CREATE FUNCTION gv.protect_{table}_update() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF {comparison} THEN
                    RAISE EXCEPTION '{table} identity is immutable';
                END IF;
                {extra}
                RETURN NEW;
            END
            $$;
            """
        )
        op.execute(
            f"CREATE TRIGGER {table}_protect_update BEFORE UPDATE ON gv.{table} "
            f"FOR EACH ROW EXECUTE FUNCTION gv.protect_{table}_update()"
        )
    for table in ("capture_sessions", "image_pairs"):
        op.execute(
            f"CREATE TRIGGER {table}_protect_update BEFORE UPDATE ON gv.{table} "
            "FOR EACH ROW EXECUTE FUNCTION gv.refuse_identity_mutation()"
        )
    for table in _PROTECTED:
        op.execute(
            f"CREATE TRIGGER {table}_protect_rows BEFORE DELETE ON gv.{table} "
            "FOR EACH ROW EXECUTE FUNCTION gv.refuse_identity_mutation()"
        )
        op.execute(
            f"CREATE TRIGGER {table}_no_truncate BEFORE TRUNCATE ON gv.{table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION gv.refuse_identity_mutation()"
        )


def _sqlite_protection() -> None:
    fields = {
        "devices": ("id", "registered_by_user_id", "created_at"),
        "samples": ("id", "sample_code", "is_pilot", "created_by_user_id", "created_at"),
        "assets": (
            "sha256",
            "first_registered_role",
            "media_type",
            "byte_size",
            "width_px",
            "height_px",
            "storage_backend",
            "created_at",
        ),
    }
    for table, immutable in fields.items():
        comparison = " OR ".join(f"NEW.{field} IS NOT OLD.{field}" for field in immutable)
        op.execute(
            f"CREATE TRIGGER {table}_protect_update BEFORE UPDATE ON {table} "
            f"WHEN {comparison} BEGIN SELECT RAISE(ABORT, '{table} identity is immutable'); END"
        )
    op.execute(
        "CREATE TRIGGER samples_protect_archive BEFORE UPDATE OF archived_at ON samples "
        "WHEN NEW.archived_at IS NOT OLD.archived_at "
        "AND (OLD.archived_at IS NOT NULL OR NEW.archived_at IS NULL) "
        "BEGIN SELECT RAISE(ABORT, 'samples archived_at can be set once'); END"
    )
    op.execute(
        "CREATE TRIGGER samples_protect_cultivar BEFORE UPDATE OF cultivar_id ON samples "
        "WHEN NEW.cultivar_id IS NOT OLD.cultivar_id "
        "AND EXISTS (SELECT 1 FROM capture_sessions WHERE sample_id = OLD.id) "
        "BEGIN SELECT RAISE(ABORT, 'samples cultivar is immutable after capture'); END"
    )
    op.execute(
        "CREATE TRIGGER assets_protect_purge BEFORE UPDATE OF purged_at ON assets "
        "WHEN NEW.purged_at IS NOT OLD.purged_at "
        "AND (OLD.purged_at IS NOT NULL OR NEW.purged_at IS NULL) "
        "BEGIN SELECT RAISE(ABORT, 'assets purged_at can be set once'); END"
    )
    for table in ("capture_sessions", "image_pairs"):
        op.execute(
            f"CREATE TRIGGER {table}_no_update BEFORE UPDATE ON {table} "
            f"BEGIN SELECT RAISE(ABORT, '{table} is immutable'); END"
        )
    for table in _PROTECTED:
        op.execute(
            f"CREATE TRIGGER {table}_no_delete BEFORE DELETE ON {table} "
            f"BEGIN SELECT RAISE(ABORT, '{table} cannot be deleted'); END"
        )


def _postgres_access() -> None:
    helpers = load_python_file(str(Path(__file__).resolve().parents[1]), "helpers.py")
    for table in (*_PROTECTED, "cultivars"):
        helpers.revoke_platform_roles(op, f"TABLE gv.{table}")
        op.execute(f"ALTER TABLE gv.{table} ENABLE ROW LEVEL SECURITY")
    for table in ("devices", "samples", "assets"):
        helpers.revoke_platform_roles(op, f"FUNCTION gv.protect_{table}_update()")
    op.execute("GRANT SELECT ON TABLE gv.devices TO gv_runtime")
    op.execute(
        "GRANT SELECT, INSERT ON TABLE gv.cultivars, gv.samples, gv.assets, "
        "gv.capture_sessions, gv.image_pairs TO gv_runtime"
    )
    for table, prefix in (
        ("devices", "devices"),
        ("cultivars", "cultivars"),
        ("samples", "samples"),
        ("assets", "assets"),
        ("capture_sessions", "sessions"),
        ("image_pairs", "pairs"),
    ):
        op.execute(
            f"CREATE POLICY {prefix}_rt_select ON gv.{table} FOR SELECT TO gv_runtime USING (true)"
        )
        if table != "devices":
            op.execute(
                f"CREATE POLICY {prefix}_rt_insert ON gv.{table} "
                "FOR INSERT TO gv_runtime WITH CHECK (true)"
            )


def upgrade() -> None:
    postgres = op.get_context().dialect.name == "postgresql"
    _create_tables("gv" if postgres else None)
    if postgres:
        _postgres_protection()
        _postgres_access()
    else:
        _sqlite_protection()


def downgrade() -> None:
    postgres = op.get_context().dialect.name == "postgresql"
    schema = "gv" if postgres else None
    for table in ("image_pairs", "capture_sessions", "assets", "samples", "cultivars", "devices"):
        op.drop_table(table, schema=schema)
    if postgres:
        for table in ("assets", "samples", "devices"):
            op.execute(f"DROP FUNCTION gv.protect_{table}_update()")
