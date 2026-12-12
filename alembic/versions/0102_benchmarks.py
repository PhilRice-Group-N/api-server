# ruff: noqa: E501
"""Immutable research benchmark reports and long-format metrics."""

from pathlib import Path

import sqlalchemy as sa
from alembic.util import load_python_file

from alembic import op

revision = "0102_benchmarks"
down_revision = "0101_evaluation"
branch_labels = None
depends_on = None

TABLES = ("dataset_versions", "evaluation_reports", "evaluation_metrics")
METRICS = (
    "mask_map50",
    "mask_map50_95",
    "chalky_iou",
    "dice",
    "r_chalk_mae",
    "accuracy",
    "sensitivity",
    "specificity",
    "f1",
    "cohen_kappa",
    "coverage",
    "registration_residual_px",
)


def upgrade() -> None:
    pg = op.get_context().dialect.name == "postgresql"
    schema = "gv" if pg else None
    stamp = sa.DateTime(timezone=True) if pg else sa.Text()

    def fk(table: str, column: str = "id") -> str:
        return f"{schema + '.' if schema else ''}{table}.{column}"

    def ref(name: str, table: str, column: str = "id") -> sa.Column:
        return sa.Column(
            name,
            sa.Uuid() if column == "id" else sa.CHAR(64),
            sa.ForeignKey(fk(table, column), ondelete="RESTRICT"),
            nullable=False,
        )

    op.create_table(
        "dataset_versions",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("version_tag", sa.Text(), nullable=False, unique=True),
        ref("manifest_sha256", "assets", "sha256"),
        sa.Column("split_strategy", sa.Text(), nullable=False),
        sa.Column("rights_confirmation_ref", sa.Text()),
        sa.Column("frozen_at", stamp),
        sa.Column("created_at", stamp, nullable=False),
        schema=schema,
    )
    op.create_table(
        "evaluation_reports",
        sa.Column("id", sa.Uuid(), primary_key=True),
        ref("report_sha256", "assets", "sha256"),
        ref("dataset_version_id", "dataset_versions"),
        sa.Column("gate", sa.Text(), nullable=False),
        sa.Column("experiment_label", sa.Text(), nullable=False),
        sa.Column("report_version", sa.Text(), nullable=False),
        sa.Column("producer_git_sha", sa.CHAR(40), nullable=False),
        sa.Column("ai_core_version", sa.Text(), nullable=False),
        ref("reference_snapshot_sha256", "assets", "sha256"),
        ref("ingested_by_user_id", "users"),
        sa.Column("created_at", stamp, nullable=False),
        sa.UniqueConstraint("report_sha256", name="uq_report_hash"),
        sa.UniqueConstraint(
            "dataset_version_id",
            "gate",
            "experiment_label",
            "report_version",
            name="uq_report_identity_version",
        ),
        sa.CheckConstraint("gate IN ('3A','3B')", name="ck_report_gate"),
        sa.CheckConstraint(
            "length(report_version) BETWEEN 1 AND 64 AND report_version NOT GLOB '*[^A-Za-z0-9._-]*'"
            if not pg
            else "length(report_version) BETWEEN 1 AND 64 AND report_version ~ '^[A-Za-z0-9._-]+$'",
            name="ck_report_version",
        ),
        schema=schema,
    )
    op.create_table(
        "evaluation_metrics",
        sa.Column("id", sa.Uuid(), primary_key=True),
        ref("report_id", "evaluation_reports"),
        sa.Column(
            "model_artifact_id",
            sa.Uuid(),
            sa.ForeignKey(fk("model_artifacts"), ondelete="RESTRICT"),
        ),
        sa.Column("model_family", sa.Text(), nullable=False),
        sa.Column("model_arm", sa.Text(), nullable=False),
        sa.Column("quantification_paradigm", sa.Text()),
        sa.Column("seed", sa.Integer()),
        sa.Column("split", sa.Text(), nullable=False),
        sa.Column("stratum", sa.Text(), nullable=False),
        sa.Column("evaluation_unit", sa.Text(), nullable=False),
        sa.Column("population", sa.Text(), nullable=False),
        sa.Column("n_denominator", sa.Integer(), nullable=False),
        sa.Column("metric_name", sa.Text(), nullable=False),
        sa.Column("value", sa.Float(), nullable=False),
        sa.Column("ci_low", sa.Float()),
        sa.Column("ci_high", sa.Float()),
        sa.Column("n_samples", sa.Integer()),
        sa.Column("n_kernels", sa.Integer()),
        sa.CheckConstraint("split IN ('val','test')", name="ck_metric_split"),
        sa.CheckConstraint(
            "evaluation_unit IN ('sample','kernel','instance')", name="ck_metric_unit"
        ),
        sa.CheckConstraint(
            "population IN ('matched_kernels','end_to_end_reference','end_to_end_predictions','all_samples')",
            name="ck_metric_population",
        ),
        sa.CheckConstraint(f"metric_name IN {METRICS}", name="ck_metric_name"),
        sa.CheckConstraint(
            "n_denominator >= 0 AND (n_samples IS NULL OR n_samples >= 0) AND (n_kernels IS NULL OR n_kernels >= 0)",
            name="ck_metric_counts",
        ),
        sa.CheckConstraint(
            "model_family <> '' AND model_arm <> '' AND stratum <> '' AND (quantification_paradigm IS NULL OR quantification_paradigm <> '')",
            name="ck_metric_nonempty",
        ),
        sa.CheckConstraint("seed IS NULL OR seed <> -2147483648", name="ck_metric_seed_sentinel"),
        schema=schema,
    )
    op.execute(
        sa.text(
            "CREATE UNIQUE INDEX uq_metric_identity ON "
            + ("gv." if pg else "")
            + "evaluation_metrics (report_id, coalesce(CAST(model_artifact_id AS TEXT), ''), model_family, model_arm, coalesce(quantification_paradigm, ''), coalesce(seed, -2147483648), split, stratum, evaluation_unit, population, n_denominator, metric_name)"
        )
    )
    if pg:
        helpers = load_python_file(str(Path(__file__).resolve().parents[1]), "helpers.py")
        for table in TABLES:
            for action in ("UPDATE", "DELETE", "TRUNCATE"):
                scope = "FOR EACH STATEMENT" if action == "TRUNCATE" else "FOR EACH ROW"
                op.execute(
                    f"CREATE TRIGGER {table}_no_{action.lower()} BEFORE {action} ON gv.{table} {scope} EXECUTE FUNCTION gv.refuse_identity_mutation()"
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
    else:
        for table in TABLES:
            for action in ("UPDATE", "DELETE"):
                op.execute(
                    f"CREATE TRIGGER {table}_no_{action.lower()} BEFORE {action} ON {table} BEGIN SELECT RAISE(ABORT, '{table} is immutable'); END"
                )


def downgrade() -> None:
    schema = "gv" if op.get_context().dialect.name == "postgresql" else None
    for table in reversed(TABLES):
        op.drop_table(table, schema=schema)
