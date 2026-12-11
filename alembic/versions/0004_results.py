# ruff: noqa: E501
"""Sealed, append-only analysis results (provisional BE-M3-04).

Revision ID: 0004_results
Revises: 0003_analysis
"""

from __future__ import annotations

from pathlib import Path

import sqlalchemy as sa
from alembic.util import load_python_file
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0004_results"
down_revision = "0003_analysis"
branch_labels = None
depends_on = None

TABLES = ("analysis_runs", "predicted_instances", "kernel_measurements", "run_seals")
LOCATIONS = "'host_api','hybrid_host_api','local_edge_legacy_pi','local_edge_pi5'"


def upgrade() -> None:
    pg = op.get_context().dialect.name == "postgresql"
    schema = "gv" if pg else None
    prefix = "gv." if pg else ""
    stamp = sa.DateTime(timezone=True) if pg else sa.Text()
    document = postgresql.JSONB(none_as_null=True) if pg else sa.JSON(none_as_null=True)

    def fk(table: str, column: str = "id") -> str:
        return f"{prefix}{table}.{column}"

    op.create_table(
        "analysis_runs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "job_id",
            sa.Uuid(),
            sa.ForeignKey(fk("job_queue"), ondelete="RESTRICT"),
            nullable=False,
            unique=True,
        ),
        sa.Column(
            "image_pair_id",
            sa.Uuid(),
            sa.ForeignKey(fk("image_pairs"), ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "model_artifact_id",
            sa.Uuid(),
            sa.ForeignKey(fk("model_artifacts"), ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("config_sha256", sa.CHAR(64), nullable=False),
        sa.Column("artifact_sha256", sa.CHAR(64), nullable=False),
        sa.Column("quantification_paradigm", sa.Text(), nullable=False),
        sa.Column("inference_location", sa.Text(), nullable=False),
        sa.Column("parent_masks_source_run_id", sa.Uuid()),
        sa.Column("manifest_json", document, nullable=False),
        sa.Column("created_at", stamp, nullable=False),
        sa.CheckConstraint(f"inference_location IN ({LOCATIONS})", name="ck_result_location"),
        sa.CheckConstraint("parent_masks_source_run_id IS NULL", name="ck_result_no_parent_reuse"),
        schema=schema,
    )
    op.create_index(
        "ix_analysis_runs_pair",
        "analysis_runs",
        ["image_pair_id", "created_at", "id"],
        schema=schema,
    )
    op.create_table(
        "predicted_instances",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "run_id",
            sa.Uuid(),
            sa.ForeignKey(fk("analysis_runs"), ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("instance_index", sa.Integer(), nullable=False),
        sa.Column("class_code", sa.Text(), nullable=False),
        sa.Column("mask_rle_json", document, nullable=False),
        sa.Column("mask_sha256", sa.CHAR(64), nullable=False),
        sa.Column("mask_width_px", sa.Integer(), nullable=False),
        sa.Column("mask_height_px", sa.Integer(), nullable=False),
        sa.Column("bbox_xyxy_px", document, nullable=False),
        sa.Column("confidence", sa.Float()),
        sa.UniqueConstraint("run_id", "instance_index", name="uq_predicted_run_index"),
        sa.CheckConstraint(
            "instance_index >= 1 AND mask_width_px > 0 AND mask_height_px > 0",
            name="ck_predicted_dimensions",
        ),
        schema=schema,
    )
    op.create_table(
        "kernel_measurements",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "run_id",
            sa.Uuid(),
            sa.ForeignKey(fk("analysis_runs"), ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("kernel_index", sa.Integer(), nullable=False),
        sa.Column("kernel_id", sa.Text(), nullable=False),
        sa.Column("measurement_validity", sa.Text(), nullable=False),
        sa.Column("is_eligible_for_chalkiness", sa.Boolean(), nullable=False),
        sa.Column("grain_pixels", sa.Integer()),
        sa.Column("chalky_pixels", sa.Integer()),
        sa.Column("r_chalk", sa.Float()),
        sa.Column("record_json", document, nullable=False),
        sa.UniqueConstraint("run_id", "kernel_index", name="uq_kernel_run_index"),
        sa.UniqueConstraint("run_id", "kernel_id", name="uq_kernel_run_id"),
        sa.CheckConstraint("kernel_index >= 1", name="ck_kernel_index"),
        sa.CheckConstraint(
            "measurement_validity IN ('valid','excluded_class','invalid_registration','invalid_missing_nir','invalid_geometry','invalid_ambiguous_association','invalid_uncertain_roi')",
            name="ck_kernel_validity",
        ),
        sa.CheckConstraint(
            "measurement_validity <> 'valid' OR (grain_pixels > 0 AND chalky_pixels >= 0 AND chalky_pixels <= grain_pixels AND r_chalk IS NOT NULL)",
            name="ck_kernel_valid_counts",
        ),
        sa.CheckConstraint(
            "measurement_validity = 'valid' OR (chalky_pixels IS NULL AND r_chalk IS NULL)",
            name="ck_kernel_invalid_null",
        ),
        schema=schema,
    )
    op.create_table(
        "run_seals",
        sa.Column(
            "run_id",
            sa.Uuid(),
            sa.ForeignKey(fk("analysis_runs"), ondelete="RESTRICT"),
            primary_key=True,
        ),
        sa.Column("manifest_json", document, nullable=False),
        sa.Column("json_bytes", sa.LargeBinary(), nullable=False),
        sa.Column("csv_bytes", sa.LargeBinary(), nullable=False),
        sa.Column("json_sha256", sa.CHAR(64), nullable=False),
        sa.Column("csv_sha256", sa.CHAR(64), nullable=False),
        sa.Column("sealed_at", stamp, nullable=False),
        schema=schema,
    )
    if pg:
        helpers = load_python_file(str(Path(__file__).resolve().parents[1]), "helpers.py")
        for table in TABLES:
            op.execute(
                f"CREATE TRIGGER {table}_no_update BEFORE UPDATE ON gv.{table} FOR EACH ROW EXECUTE FUNCTION gv.refuse_identity_mutation()"
            )
            op.execute(
                f"CREATE TRIGGER {table}_no_delete BEFORE DELETE ON gv.{table} FOR EACH ROW EXECUTE FUNCTION gv.refuse_identity_mutation()"
            )
            op.execute(
                f"CREATE TRIGGER {table}_no_truncate BEFORE TRUNCATE ON gv.{table} FOR EACH STATEMENT EXECUTE FUNCTION gv.refuse_identity_mutation()"
            )
            helpers.revoke_platform_roles(op, f"TABLE gv.{table}")
            op.execute(f"ALTER TABLE gv.{table} ENABLE ROW LEVEL SECURITY")
            op.execute(f"GRANT SELECT, INSERT ON TABLE gv.{table} TO gv_runtime")
            op.execute(
                f"CREATE POLICY {table}_rt_select ON gv.{table} FOR SELECT TO gv_runtime USING (true)"
            )
            op.execute(
                f"CREATE POLICY {table}_rt_insert ON gv.{table} FOR INSERT TO gv_runtime WITH CHECK (true)"
            )
        for table in ("predicted_instances", "kernel_measurements"):
            op.execute(
                f"CREATE FUNCTION gv.protect_{table}_insert() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF EXISTS (SELECT 1 FROM gv.run_seals WHERE run_id = NEW.run_id) THEN RAISE EXCEPTION 'run is sealed'; END IF; RETURN NEW; END $$"
            )
            op.execute(
                f"CREATE TRIGGER {table}_seal_guard BEFORE INSERT ON gv.{table} FOR EACH ROW EXECUTE FUNCTION gv.protect_{table}_insert()"
            )
            helpers.revoke_platform_roles(op, f"FUNCTION gv.protect_{table}_insert()")
    else:
        for table in TABLES:
            op.execute(
                f"CREATE TRIGGER {table}_no_update BEFORE UPDATE ON {table} BEGIN SELECT RAISE(ABORT, 'result is immutable'); END"
            )
            op.execute(
                f"CREATE TRIGGER {table}_no_delete BEFORE DELETE ON {table} BEGIN SELECT RAISE(ABORT, 'result is immutable'); END"
            )
        for table in ("predicted_instances", "kernel_measurements"):
            op.execute(
                f"CREATE TRIGGER {table}_seal_guard BEFORE INSERT ON {table} WHEN EXISTS (SELECT 1 FROM run_seals WHERE run_id = NEW.run_id) BEGIN SELECT RAISE(ABORT, 'run is sealed'); END"
            )


def downgrade() -> None:
    pg = op.get_context().dialect.name == "postgresql"
    for table in reversed(TABLES):
        op.drop_table(table, schema="gv" if pg else None)
    if pg:
        for table in ("predicted_instances", "kernel_measurements"):
            op.execute(f"DROP FUNCTION gv.protect_{table}_insert()")
