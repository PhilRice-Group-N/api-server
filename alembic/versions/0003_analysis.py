# ruff: noqa: E501
"""Durable analysis registry and queue (BE-M3-02).

Model artifact columns are provisional under owner approval; L1 AI Core agreement is outstanding.

Revision ID: 0003_analysis
Revises: 0002_capture
"""

from __future__ import annotations

from pathlib import Path

import sqlalchemy as sa
from alembic.util import load_python_file
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0003_analysis"
down_revision = "0002_capture"
branch_labels = None
depends_on = None
_TABLES = ("calibration_profiles", "model_artifacts", "job_queue", "job_attempts")


def _hash_check(column: str, name: str, *, postgres: bool) -> sa.CheckConstraint:
    expression = (
        f"{column} ~ '^[0-9a-f]{{64}}$'"
        if postgres
        else f"length({column}) = 64 AND {column} NOT GLOB '*[^0-9a-f]*'"
    )
    return sa.CheckConstraint(expression, name=name)


def _create_tables(schema: str | None) -> None:
    pg = schema is not None
    stamp = sa.DateTime(timezone=True) if pg else sa.Text()
    document = postgresql.JSONB(none_as_null=True) if pg else sa.JSON(none_as_null=True)

    def fk(table: str, column: str = "id") -> str:
        return f"{schema + '.' if schema else ''}{table}.{column}"

    def ref(name: str, table: str, column: str = "id", *, required: bool = False):
        return sa.Column(
            name,
            sa.Uuid() if column == "id" else sa.CHAR(64),
            sa.ForeignKey(fk(table, column), ondelete="RESTRICT"),
            nullable=not required,
        )

    op.create_table(
        "calibration_profiles",
        sa.Column("id", sa.Uuid(), primary_key=True),
        ref("device_id", "devices"),
        sa.Column("version_tag", sa.Text(), nullable=False),
        sa.Column("image_width_px", sa.Integer(), nullable=False),
        sa.Column("image_height_px", sa.Integer(), nullable=False),
        sa.Column("px_per_mm", sa.Float()),
        sa.Column("reprojection_rms_px", sa.Float()),
        sa.Column("nir_chalky_polarity", sa.Text()),
        *(
            sa.Column(name, sa.Float())
            for name in (
                "nir_clear_min",
                "nir_clear_max",
                "nir_chalky_min",
                "nir_chalky_max",
                "residual_mean_px",
                "residual_p95_px",
                "residual_max_px",
            )
        ),
        sa.Column("residual_measurement_source", sa.Text()),
        sa.Column("warp_model", sa.Text()),
        sa.Column("is_valid", sa.Boolean(), nullable=False),
        sa.Column("calibrated_at", stamp, nullable=False),
        sa.Column("valid_until", stamp),
        ref("calibration_report_sha256", "assets", "sha256"),
        sa.Column("created_at", stamp, nullable=False),
        sa.CheckConstraint(
            "image_width_px > 0 AND image_height_px > 0", name="ck_calibration_dimensions"
        ),
        sa.CheckConstraint("px_per_mm IS NULL OR px_per_mm > 0", name="ck_calibration_scale"),
        sa.CheckConstraint(
            "nir_chalky_polarity IN ('brighter','darker')", name="ck_calibration_polarity"
        ),
        sa.CheckConstraint(
            "residual_measurement_source IN ('calibration_target','embedded_landmarks')",
            name="ck_calibration_source",
        ),
        sa.CheckConstraint("warp_model IN ('euclidean','affine')", name="ck_calibration_warp"),
        _hash_check("calibration_report_sha256", "ck_calibration_report_hash", postgres=pg),
        schema=schema,
    )
    for name, columns, condition in (
        ("uq_calibration_device_version", ["device_id", "version_tag"], "device_id IS NOT NULL"),
        ("uq_calibration_global_version", ["version_tag"], "device_id IS NULL"),
    ):
        op.create_index(
            name,
            "calibration_profiles",
            columns,
            unique=True,
            schema=schema,
            postgresql_where=sa.text(condition),
            sqlite_where=sa.text(condition),
        )
    op.create_table(
        "model_artifacts",
        sa.Column("id", sa.Uuid(), primary_key=True),
        *(
            sa.Column(name, sa.Text(), nullable=False)
            for name in ("family", "arm_code", "version_tag", "runtime_format", "precision")
        ),
        ref("sha256", "assets", "sha256", required=True),
        ref("secondary_sha256", "assets", "sha256"),
        ref("artifact_manifest_sha256", "assets", "sha256", required=True),
        sa.Column("artifact_identity_sha256", sa.CHAR(64), nullable=False, unique=True),
        sa.Column("input_channels", sa.Integer(), nullable=False),
        sa.Column("input_size", sa.Integer(), nullable=False),
        sa.Column("class_map_json", document, nullable=False),
        ref("training_manifest_sha256", "assets", "sha256"),
        sa.Column("dataset_version_tag", sa.Text()),
        sa.Column("license_id", sa.Text()),
        ref("registered_by_user_id", "users", required=True),
        sa.Column("created_at", stamp, nullable=False),
        sa.Column("retired_at", stamp),
        sa.UniqueConstraint(
            "family",
            "arm_code",
            "version_tag",
            "precision",
            "runtime_format",
            name="uq_model_artifact_version",
        ),
        sa.CheckConstraint(
            "family IN ('yolo26n-seg','yolo11n-seg','rf-detr-seg-nano','rtmdet-ins-tiny')",
            name="ck_model_family",
        ),
        sa.CheckConstraint(
            "arm_code IN ('A_rgb','B_nir','C_dual_branch','D_4ch_early_fusion')",
            name="ck_model_arm",
        ),
        sa.CheckConstraint("runtime_format IN ('onnx','ncnn')", name="ck_model_runtime"),
        sa.CheckConstraint("precision IN ('fp32','fp16','int8')", name="ck_model_precision"),
        sa.CheckConstraint(
            "(arm_code = 'C_dual_branch') = (secondary_sha256 IS NOT NULL)",
            name="ck_model_secondary",
        ),
        sa.CheckConstraint("input_channels IN (3,4) AND input_size > 0", name="ck_model_input"),
        *(
            _hash_check(name, f"ck_model_{name}", postgres=pg)
            for name in (
                "sha256",
                "secondary_sha256",
                "artifact_manifest_sha256",
                "artifact_identity_sha256",
                "training_manifest_sha256",
            )
        ),
        schema=schema,
    )
    op.create_table(
        "job_queue",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("run_id", sa.Uuid(), nullable=False, unique=True),
        sa.Column("idempotency_key", sa.Text(), nullable=False, unique=True),
        sa.Column("request_sha256", sa.CHAR(64), nullable=False),
        ref("image_pair_id", "image_pairs", required=True),
        ref("model_artifact_id", "model_artifacts", required=True),
        sa.Column("quantification_paradigm", sa.Text(), nullable=False),
        sa.Column("runtime_config_json", document, nullable=False),
        sa.Column("config_sha256", sa.CHAR(64), nullable=False),
        ref("calibration_profile_id", "calibration_profiles"),
        sa.Column("parent_masks_source_run_id", sa.Uuid()),
        sa.Column("inference_location", sa.Text(), nullable=False),
        ref("requested_by_user_id", "users"),
        ref("requested_by_device_id", "devices"),
        sa.Column("status", sa.Text(), nullable=False, server_default="queued"),
        sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("max_attempts", sa.Integer(), nullable=False),
        sa.Column("worker_lease_id", sa.Text()),
        sa.Column("lease_generation", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("lease_expires_at_ms", sa.BigInteger()),
        sa.Column("next_attempt_at_ms", sa.BigInteger(), nullable=False),
        sa.Column("last_error", sa.Text()),
        sa.Column("last_error_class", sa.Text()),
        sa.Column("created_at", stamp, nullable=False),
        sa.Column("updated_at", stamp, nullable=False),
        sa.Column("finished_at", stamp),
        sa.CheckConstraint("length(idempotency_key) BETWEEN 1 AND 300", name="ck_job_key"),
        *(
            _hash_check(name, f"ck_job_{name}", postgres=pg)
            for name in ("request_sha256", "config_sha256")
        ),
        sa.CheckConstraint(
            "quantification_paradigm IN ('paradigm_1_end_to_end','paradigm_2_modular_nir')",
            name="ck_job_paradigm",
        ),
        sa.CheckConstraint(
            "inference_location IN ('host_api','hybrid_host_api')", name="ck_job_location"
        ),
        sa.CheckConstraint(
            "(requested_by_user_id IS NULL) <> (requested_by_device_id IS NULL)",
            name="ck_job_requester",
        ),
        sa.CheckConstraint(
            "status IN ('queued','running','succeeded','failed','cancelled')", name="ck_job_status"
        ),
        sa.CheckConstraint(
            "attempt_count >= 0 AND max_attempts >= 1 AND attempt_count <= max_attempts AND lease_generation >= 0 AND lease_generation = attempt_count",
            name="ck_job_attempt_counts",
        ),
        sa.CheckConstraint(
            "status <> 'running' OR (worker_lease_id IS NOT NULL AND lease_expires_at_ms IS NOT NULL)",
            name="ck_job_running_lease",
        ),
        sa.CheckConstraint(
            "status = 'running' OR lease_expires_at_ms IS NULL", name="ck_job_inactive_lease"
        ),
        sa.CheckConstraint(
            "(status IN ('succeeded','failed','cancelled')) = (finished_at IS NOT NULL)",
            name="ck_job_finished",
        ),
        sa.CheckConstraint(
            "last_error IS NULL OR length(last_error) <= 2000", name="ck_job_error_length"
        ),
        sa.CheckConstraint(
            "last_error_class IN ('transient','permanent')", name="ck_job_error_class"
        ),
        schema=schema,
    )
    for name, column, condition in (
        ("ix_job_queue_ready", "next_attempt_at_ms", "status = 'queued'"),
        ("ix_job_queue_expiring", "lease_expires_at_ms", "status = 'running'"),
    ):
        op.create_index(
            name,
            "job_queue",
            [column],
            schema=schema,
            postgresql_where=sa.text(condition),
            sqlite_where=sa.text(condition),
        )
    op.create_index("ix_job_queue_image_pair", "job_queue", ["image_pair_id"], schema=schema)
    op.create_table(
        "job_attempts",
        sa.Column("id", sa.Uuid(), primary_key=True),
        ref("job_id", "job_queue", required=True),
        sa.Column("attempt_no", sa.Integer(), nullable=False),
        sa.Column("lease_generation", sa.Integer(), nullable=False),
        sa.Column("worker_lease_id", sa.Text(), nullable=False),
        sa.Column("started_at", stamp, nullable=False),
        sa.Column("ended_at", stamp),
        sa.Column("outcome", sa.Text()),
        sa.Column("error_message", sa.Text()),
        sa.UniqueConstraint("job_id", "attempt_no", name="uq_attempt_number"),
        sa.UniqueConstraint("job_id", "lease_generation", name="uq_attempt_generation"),
        sa.CheckConstraint("attempt_no >= 1 AND lease_generation >= 1", name="ck_attempt_numbers"),
        sa.CheckConstraint(
            "outcome IN ('succeeded','failed_transient','failed_permanent','lease_expired')",
            name="ck_attempt_outcome",
        ),
        sa.CheckConstraint("(ended_at IS NULL) = (outcome IS NULL)", name="ck_attempt_closed"),
        sa.CheckConstraint(
            "error_message IS NULL OR length(error_message) <= 2000", name="ck_attempt_error_length"
        ),
        schema=schema,
    )


_IMMUTABLE_JOB = (
    "id",
    "run_id",
    "idempotency_key",
    "request_sha256",
    "image_pair_id",
    "model_artifact_id",
    "quantification_paradigm",
    "runtime_config_json",
    "config_sha256",
    "calibration_profile_id",
    "parent_masks_source_run_id",
    "inference_location",
    "requested_by_user_id",
    "requested_by_device_id",
    "max_attempts",
    "created_at",
)
_ATTEMPT_IDENTITY = (
    "id",
    "job_id",
    "attempt_no",
    "lease_generation",
    "worker_lease_id",
    "started_at",
)
_MODEL_IDENTITY = (
    "id",
    "family",
    "arm_code",
    "version_tag",
    "runtime_format",
    "precision",
    "sha256",
    "secondary_sha256",
    "artifact_manifest_sha256",
    "artifact_identity_sha256",
    "input_channels",
    "input_size",
    "class_map_json",
    "training_manifest_sha256",
    "dataset_version_tag",
    "license_id",
    "registered_by_user_id",
    "created_at",
)


def _bad_update(table: str, pg: bool) -> str:
    def diff(col):
        return f"NEW.{col} IS DISTINCT FROM OLD.{col}" if pg else f"NEW.{col} IS NOT OLD.{col}"

    if table == "calibration_profiles":
        return "TRUE" if pg else "1"
    if table == "model_artifacts":
        return " OR ".join(
            [
                *(diff(c) for c in _MODEL_IDENTITY),
                "OLD.retired_at IS NOT NULL",
                "NEW.retired_at IS NULL",
            ]
        )
    if table == "job_attempts":
        return " OR ".join(
            [
                *(diff(c) for c in _ATTEMPT_IDENTITY),
                "OLD.ended_at IS NOT NULL",
                "NEW.ended_at IS NULL",
                "NEW.outcome IS NULL",
            ]
        )
    return " OR ".join(
        [
            *(diff(c) for c in _IMMUTABLE_JOB if c != "runtime_config_json"),
            "NEW.runtime_config_json::jsonb IS DISTINCT FROM OLD.runtime_config_json::jsonb"
            if pg
            else diff("runtime_config_json"),
            "OLD.status IN ('succeeded','failed','cancelled')",
            "NEW.lease_generation < OLD.lease_generation",
            "NEW.attempt_count < OLD.attempt_count",
        ]
    )


def _postgres_protection() -> None:
    for table in _TABLES:
        bad = _bad_update(table, True)
        op.execute(
            f"CREATE FUNCTION gv.protect_{table}_update() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF {bad} THEN RAISE EXCEPTION '{table} protected update'; END IF; RETURN NEW; END $$"
        )
        op.execute(
            f"CREATE TRIGGER {table}_protect_update BEFORE UPDATE ON gv.{table} FOR EACH ROW EXECUTE FUNCTION gv.protect_{table}_update()"
        )
        for action, suffix in (("DELETE", "rows"), ("TRUNCATE", "truncate")):
            scope = "FOR EACH ROW" if action == "DELETE" else "FOR EACH STATEMENT"
            op.execute(
                f"CREATE TRIGGER {table}_no_{suffix} BEFORE {action} ON gv.{table} {scope} EXECUTE FUNCTION gv.refuse_identity_mutation()"
            )


def _sqlite_protection() -> None:
    for table in _TABLES:
        bad = _bad_update(table, False)
        op.execute(
            f"CREATE TRIGGER {table}_protect_update BEFORE UPDATE ON {table} WHEN {bad} BEGIN SELECT RAISE(ABORT, '{table} protected update'); END"
        )
        op.execute(
            f"CREATE TRIGGER {table}_no_delete BEFORE DELETE ON {table} BEGIN SELECT RAISE(ABORT, '{table} cannot be deleted'); END"
        )


def _postgres_access() -> None:
    helpers = load_python_file(str(Path(__file__).resolve().parents[1]), "helpers.py")
    for table in _TABLES:
        helpers.revoke_platform_roles(op, f"TABLE gv.{table}")
        helpers.revoke_platform_roles(op, f"FUNCTION gv.protect_{table}_update()")
        op.execute(f"ALTER TABLE gv.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"GRANT SELECT, INSERT ON TABLE gv.{table} TO gv_runtime")
        op.execute(
            f"CREATE POLICY {table}_rt_select ON gv.{table} FOR SELECT TO gv_runtime USING (true)"
        )
        op.execute(
            f"CREATE POLICY {table}_rt_insert ON gv.{table} FOR INSERT TO gv_runtime WITH CHECK (true)"
        )
    for table, columns in (
        ("model_artifacts", "retired_at"),
        (
            "job_queue",
            "status, attempt_count, worker_lease_id, lease_generation, lease_expires_at_ms, next_attempt_at_ms, last_error, last_error_class, updated_at, finished_at",
        ),
        ("job_attempts", "ended_at, outcome, error_message"),
    ):
        op.execute(f"GRANT UPDATE ({columns}) ON TABLE gv.{table} TO gv_runtime")
        op.execute(
            f"CREATE POLICY {table}_rt_update ON gv.{table} FOR UPDATE TO gv_runtime USING (true) WITH CHECK (true)"
        )


def upgrade() -> None:
    pg = op.get_context().dialect.name == "postgresql"
    _create_tables("gv" if pg else None)
    if pg:
        _postgres_protection()
        _postgres_access()
    else:
        _sqlite_protection()


def downgrade() -> None:
    pg = op.get_context().dialect.name == "postgresql"
    for table in reversed(_TABLES):
        op.drop_table(table, schema="gv" if pg else None)
    if pg:
        for table in _TABLES:
            op.execute(f"DROP FUNCTION gv.protect_{table}_update()")
