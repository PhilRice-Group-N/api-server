# ruff: noqa: E501
"""Blinded human evaluation and admissible instance matches.

Revision ID: 0101_evaluation
Revises: 0005_device_sync
"""

from __future__ import annotations

from pathlib import Path

import sqlalchemy as sa
from alembic.util import load_python_file

from alembic import op

revision = "0101_evaluation"
down_revision = "0005_device_sync"
branch_labels = None
depends_on = None

TABLES = (
    "evaluators",
    "evaluator_assignments",
    "reference_kernels",
    "evaluator_submissions",
    "adjudications",
    "adjudication_inputs",
    "instance_reference_matches",
)


def upgrade() -> None:
    pg = op.get_context().dialect.name == "postgresql"
    schema = "gv" if pg else None
    prefix = "gv." if pg else ""
    stamp = sa.DateTime(timezone=True) if pg else sa.Text()

    def ref(table: str, column: str = "id") -> sa.ForeignKey:
        return sa.ForeignKey(f"{prefix}{table}.{column}", ondelete="RESTRICT")

    op.create_table(
        "evaluators",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("user_id", sa.Uuid(), ref("users"), nullable=False, unique=True),
        sa.Column("evaluator_code", sa.Text(), nullable=False, unique=True),
        sa.Column("evaluator_role", sa.Text(), nullable=False),
        sa.Column("created_at", stamp, nullable=False),
        sa.CheckConstraint("evaluator_role IN ('primary','adjudicator')", name="ck_evaluator_role"),
        schema=schema,
    )
    op.create_table(
        "evaluator_assignments",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("evaluator_id", sa.Uuid(), ref("evaluators"), nullable=False),
        sa.Column("image_pair_id", sa.Uuid(), ref("image_pairs"), nullable=False),
        sa.Column("assignment_kind", sa.Text(), nullable=False),
        sa.Column("protocol_version", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("assigned_by_user_id", sa.Uuid(), ref("users"), nullable=False),
        sa.Column("assigned_at", stamp, nullable=False),
        sa.Column("submitted_at", stamp),
        sa.UniqueConstraint(
            "evaluator_id", "image_pair_id", "assignment_kind", name="uq_evaluator_assignment"
        ),
        sa.CheckConstraint(
            "assignment_kind IN ('rating','adjudication')", name="ck_assignment_kind"
        ),
        sa.CheckConstraint(
            "status IN ('assigned','submitted','withdrawn')", name="ck_assignment_status"
        ),
        schema=schema,
    )
    op.create_table(
        "reference_kernels",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("image_pair_id", sa.Uuid(), ref("image_pairs"), nullable=False),
        sa.Column("canonical_kernel_index", sa.Integer(), nullable=False),
        *[
            sa.Column(name, sa.Integer(), nullable=False)
            for name in ("bbox_x_min", "bbox_y_min", "bbox_x_max", "bbox_y_max")
        ],
        sa.Column("grain_mask_rle", sa.Text(), nullable=False),
        sa.Column("grain_mask_rle_sha256", sa.CHAR(64), nullable=False),
        sa.Column("annotation_version", sa.Text(), nullable=False),
        sa.Column("created_by_user_id", sa.Uuid(), ref("users"), nullable=False),
        sa.Column("created_at", stamp, nullable=False),
        sa.UniqueConstraint(
            "image_pair_id", "canonical_kernel_index", name="uq_reference_pair_index"
        ),
        sa.CheckConstraint(
            "canonical_kernel_index >= 1 AND bbox_x_min < bbox_x_max AND bbox_y_min < bbox_y_max",
            name="ck_reference_bounds",
        ),
        schema=schema,
    )
    op.create_table(
        "evaluator_submissions",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("assignment_id", sa.Uuid(), ref("evaluator_assignments"), nullable=False),
        sa.Column("reference_kernel_id", sa.Uuid(), ref("reference_kernels"), nullable=False),
        sa.Column("evaluator_id", sa.Uuid(), ref("evaluators"), nullable=False),
        sa.Column("judgment", sa.Text(), nullable=False),
        sa.Column("chalk_mask_status", sa.Text(), nullable=False),
        sa.Column("chalk_mask_rle", sa.Text()),
        sa.Column("chalk_mask_rle_sha256", sa.CHAR(64)),
        sa.Column("grain_mask_rle", sa.Text()),
        sa.Column("grain_mask_rle_sha256", sa.CHAR(64)),
        sa.Column("annotation_version", sa.Text(), nullable=False),
        sa.Column("ai_labels_hidden", sa.Boolean(), nullable=False),
        sa.Column("submitted_at", stamp, nullable=False),
        sa.UniqueConstraint(
            "evaluator_id",
            "reference_kernel_id",
            "annotation_version",
            name="uq_evaluator_submission_version",
        ),
        sa.CheckConstraint(
            "judgment IN ('chalky','not_chalky','cannot_judge')", name="ck_submission_judgment"
        ),
        sa.CheckConstraint(
            "chalk_mask_status IN ('provided','empty_valid','not_required','cannot_judge')",
            name="ck_submission_mask_status",
        ),
        sa.CheckConstraint(
            "(chalk_mask_status = 'provided') = (chalk_mask_rle IS NOT NULL)",
            name="ck_submission_mask_presence",
        ),
        sa.CheckConstraint(
            "(judgment = 'cannot_judge') = (chalk_mask_status = 'cannot_judge')",
            name="ck_submission_abstention",
        ),
        sa.CheckConstraint("ai_labels_hidden", name="ck_submission_blinded"),
        schema=schema,
    )
    op.create_table(
        "adjudications",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("reference_kernel_id", sa.Uuid(), ref("reference_kernels"), nullable=False),
        sa.Column("adjudication_version", sa.Integer(), nullable=False),
        sa.Column("supersedes_adjudication_id", sa.Uuid(), ref("adjudications")),
        sa.Column("adjudicator_evaluator_id", sa.Uuid(), ref("evaluators"), nullable=False),
        sa.Column("adjudicated_is_chalky", sa.Boolean(), nullable=False),
        sa.Column("reference_chalk_rle", sa.Text()),
        sa.Column("reference_chalk_rle_sha256", sa.CHAR(64)),
        sa.Column("reference_grain_pixels", sa.BigInteger()),
        sa.Column("reference_chalky_pixels", sa.BigInteger()),
        sa.Column("reference_r_chalk", sa.Float()),
        sa.Column("notes", sa.Text()),
        sa.Column("decided_at", stamp, nullable=False),
        sa.UniqueConstraint(
            "reference_kernel_id", "adjudication_version", name="uq_adjudication_version"
        ),
        sa.CheckConstraint("adjudication_version >= 1", name="ck_adjudication_version"),
        schema=schema,
    )
    op.create_table(
        "adjudication_inputs",
        sa.Column("adjudication_id", sa.Uuid(), ref("adjudications"), primary_key=True),
        sa.Column("submission_id", sa.Uuid(), ref("evaluator_submissions"), primary_key=True),
        schema=schema,
    )
    op.create_table(
        "instance_reference_matches",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("run_id", sa.Uuid(), ref("analysis_runs"), nullable=False),
        sa.Column("matching_algorithm_version", sa.Text(), nullable=False),
        sa.Column("predicted_instance_id", sa.Uuid(), ref("predicted_instances")),
        sa.Column("reference_kernel_id", sa.Uuid(), ref("reference_kernels")),
        sa.Column("match_status", sa.Text(), nullable=False),
        sa.Column("mask_iou", sa.Float()),
        sa.Column("created_at", stamp, nullable=False),
        sa.CheckConstraint(
            "(match_status = 'matched' AND predicted_instance_id IS NOT NULL AND reference_kernel_id IS NOT NULL AND mask_iou IS NOT NULL) OR (match_status = 'unmatched_prediction' AND predicted_instance_id IS NOT NULL AND reference_kernel_id IS NULL AND mask_iou IS NULL) OR (match_status = 'unmatched_reference' AND predicted_instance_id IS NULL AND reference_kernel_id IS NOT NULL AND mask_iou IS NULL)",
            name="ck_match_status_fields",
        ),
        sa.CheckConstraint(
            "mask_iou IS NULL OR (mask_iou >= 0 AND mask_iou <= 1)", name="ck_match_iou_range"
        ),
        schema=schema,
    )
    for field in ("predicted_instance_id", "reference_kernel_id"):
        op.create_index(
            f"uq_match_run_version_{field}",
            "instance_reference_matches",
            ["run_id", "matching_algorithm_version", field],
            unique=True,
            schema=schema,
            sqlite_where=sa.text(f"{field} IS NOT NULL"),
            postgresql_where=sa.text(f"{field} IS NOT NULL"),
        )
    if pg:
        helpers = load_python_file(str(Path(__file__).resolve().parents[1]), "helpers.py")
        for table in TABLES:
            if table == "evaluator_assignments":
                op.execute(
                    "CREATE FUNCTION gv.protect_evaluator_assignment() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF OLD.status = 'assigned' AND ((NEW.status = 'submitted' AND NEW.submitted_at IS NOT NULL) OR (NEW.status = 'withdrawn' AND NEW.submitted_at IS NULL)) AND (to_jsonb(NEW) - 'status' - 'submitted_at') = (to_jsonb(OLD) - 'status' - 'submitted_at') THEN RETURN NEW; END IF; RAISE EXCEPTION 'assignment is immutable'; END $$"
                )
                update_func = "gv.protect_evaluator_assignment()"
                helpers.revoke_platform_roles(op, "FUNCTION gv.protect_evaluator_assignment()")
            else:
                update_func = "gv.refuse_identity_mutation()"
            op.execute(
                f"CREATE TRIGGER {table}_no_update BEFORE UPDATE ON gv.{table} FOR EACH ROW EXECUTE FUNCTION {update_func}"
            )
            op.execute(
                f"CREATE TRIGGER {table}_no_delete BEFORE DELETE ON gv.{table} FOR EACH ROW EXECUTE FUNCTION gv.refuse_identity_mutation()"
            )
            op.execute(
                f"CREATE TRIGGER {table}_no_truncate BEFORE TRUNCATE ON gv.{table} FOR EACH STATEMENT EXECUTE FUNCTION gv.refuse_identity_mutation()"
            )
            helpers.revoke_platform_roles(op, f"TABLE gv.{table}")
            op.execute(f"ALTER TABLE gv.{table} ENABLE ROW LEVEL SECURITY")
            op.execute(
                f"GRANT SELECT, INSERT{', UPDATE' if table == 'evaluator_assignments' else ''} ON TABLE gv.{table} TO gv_runtime"
            )
            op.execute(
                f"CREATE POLICY {table}_rt_select ON gv.{table} FOR SELECT TO gv_runtime USING (true)"
            )
            op.execute(
                f"CREATE POLICY {table}_rt_insert ON gv.{table} FOR INSERT TO gv_runtime WITH CHECK (true)"
            )
            if table == "evaluator_assignments":
                op.execute(
                    "CREATE POLICY evaluator_assignments_rt_update ON gv.evaluator_assignments FOR UPDATE TO gv_runtime USING (true) WITH CHECK (true)"
                )
    else:
        for table in TABLES:
            if table == "evaluator_assignments":
                op.execute(
                    "CREATE TRIGGER evaluator_assignments_no_update BEFORE UPDATE ON evaluator_assignments WHEN NOT (OLD.status = 'assigned' AND ((NEW.status = 'submitted' AND NEW.submitted_at IS NOT NULL) OR (NEW.status = 'withdrawn' AND NEW.submitted_at IS NULL)) AND NEW.id = OLD.id AND NEW.evaluator_id = OLD.evaluator_id AND NEW.image_pair_id = OLD.image_pair_id AND NEW.assignment_kind = OLD.assignment_kind AND NEW.protocol_version = OLD.protocol_version AND NEW.assigned_by_user_id = OLD.assigned_by_user_id AND NEW.assigned_at = OLD.assigned_at) BEGIN SELECT RAISE(ABORT, 'assignment is immutable'); END"
                )
            else:
                op.execute(
                    f"CREATE TRIGGER {table}_no_update BEFORE UPDATE ON {table} BEGIN SELECT RAISE(ABORT, 'evaluation row is immutable'); END"
                )
            op.execute(
                f"CREATE TRIGGER {table}_no_delete BEFORE DELETE ON {table} BEGIN SELECT RAISE(ABORT, 'evaluation row is immutable'); END"
            )


def downgrade() -> None:
    pg = op.get_context().dialect.name == "postgresql"
    for table in reversed(TABLES):
        op.drop_table(table, schema="gv" if pg else None)
    if pg:
        op.execute("DROP FUNCTION gv.protect_evaluator_assignment()")
