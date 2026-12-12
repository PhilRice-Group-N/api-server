"""Owned metadata for blinded evaluation and instance match tables."""

# ruff: noqa: E501

from __future__ import annotations

from sqlalchemy import (
    CHAR,
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    Table,
    Text,
    UniqueConstraint,
    Uuid,
    text,
)

from app.models.identity import IdentityBase

metadata = IdentityBase.metadata
stamp = DateTime(timezone=True).with_variant(Text(), "sqlite")


def key(name: str, target: str, *, nullable: bool = False, primary_key: bool = False):
    return Column(
        name,
        Uuid(),
        ForeignKey(f"gv.{target}.id", ondelete="RESTRICT"),
        nullable=nullable,
        primary_key=primary_key,
    )


def ident():
    return Column("id", Uuid(), primary_key=True)


def check(expression: str, name: str):
    return CheckConstraint(expression, name=name)


evaluators = Table(
    "evaluators",
    metadata,
    ident(),
    key("user_id", "users"),
    Column("evaluator_code", Text(), nullable=False),
    Column("evaluator_role", Text(), nullable=False),
    Column("created_at", stamp, nullable=False),
    UniqueConstraint("user_id"),
    UniqueConstraint("evaluator_code"),
    check("evaluator_role IN ('primary','adjudicator')", "ck_evaluator_role"),
)

evaluator_assignments = Table(
    "evaluator_assignments",
    metadata,
    ident(),
    key("evaluator_id", "evaluators"),
    key("image_pair_id", "image_pairs"),
    Column("assignment_kind", Text(), nullable=False),
    Column("protocol_version", Text(), nullable=False),
    Column("status", Text(), nullable=False),
    key("assigned_by_user_id", "users"),
    Column("assigned_at", stamp, nullable=False),
    Column("submitted_at", stamp),
    UniqueConstraint(
        "evaluator_id", "image_pair_id", "assignment_kind", name="uq_evaluator_assignment"
    ),
    check("assignment_kind IN ('rating','adjudication')", "ck_assignment_kind"),
    check("status IN ('assigned','submitted','withdrawn')", "ck_assignment_status"),
)

reference_kernels = Table(
    "reference_kernels",
    metadata,
    ident(),
    key("image_pair_id", "image_pairs"),
    Column("canonical_kernel_index", Integer(), nullable=False),
    *(
        Column(name, Integer(), nullable=False)
        for name in ("bbox_x_min", "bbox_y_min", "bbox_x_max", "bbox_y_max")
    ),
    Column("grain_mask_rle", Text(), nullable=False),
    Column("grain_mask_rle_sha256", CHAR(64), nullable=False),
    Column("annotation_version", Text(), nullable=False),
    key("created_by_user_id", "users"),
    Column("created_at", stamp, nullable=False),
    UniqueConstraint("image_pair_id", "canonical_kernel_index", name="uq_reference_pair_index"),
    check(
        "canonical_kernel_index >= 1 AND bbox_x_min < bbox_x_max AND bbox_y_min < bbox_y_max",
        "ck_reference_bounds",
    ),
)

evaluator_submissions = Table(
    "evaluator_submissions",
    metadata,
    ident(),
    key("assignment_id", "evaluator_assignments"),
    key("reference_kernel_id", "reference_kernels"),
    key("evaluator_id", "evaluators"),
    Column("judgment", Text(), nullable=False),
    Column("chalk_mask_status", Text(), nullable=False),
    Column("chalk_mask_rle", Text()),
    Column("chalk_mask_rle_sha256", CHAR(64)),
    Column("grain_mask_rle", Text()),
    Column("grain_mask_rle_sha256", CHAR(64)),
    Column("annotation_version", Text(), nullable=False),
    Column("ai_labels_hidden", Boolean(), nullable=False),
    Column("submitted_at", stamp, nullable=False),
    UniqueConstraint(
        "evaluator_id",
        "reference_kernel_id",
        "annotation_version",
        name="uq_evaluator_submission_version",
    ),
    check("judgment IN ('chalky','not_chalky','cannot_judge')", "ck_submission_judgment"),
    check(
        "chalk_mask_status IN ('provided','empty_valid','not_required','cannot_judge')",
        "ck_submission_mask_status",
    ),
    check(
        "(chalk_mask_status = 'provided') = (chalk_mask_rle IS NOT NULL)",
        "ck_submission_mask_presence",
    ),
    check(
        "(judgment = 'cannot_judge') = (chalk_mask_status = 'cannot_judge')",
        "ck_submission_abstention",
    ),
    check("ai_labels_hidden", "ck_submission_blinded"),
)

adjudications = Table(
    "adjudications",
    metadata,
    ident(),
    key("reference_kernel_id", "reference_kernels"),
    Column("adjudication_version", Integer(), nullable=False),
    key("supersedes_adjudication_id", "adjudications", nullable=True),
    key("adjudicator_evaluator_id", "evaluators"),
    Column("adjudicated_is_chalky", Boolean(), nullable=False),
    Column("reference_chalk_rle", Text()),
    Column("reference_chalk_rle_sha256", CHAR(64)),
    Column("reference_grain_pixels", BigInteger()),
    Column("reference_chalky_pixels", BigInteger()),
    Column("reference_r_chalk", Float()),
    Column("notes", Text()),
    Column("decided_at", stamp, nullable=False),
    UniqueConstraint("reference_kernel_id", "adjudication_version", name="uq_adjudication_version"),
    check("adjudication_version >= 1", "ck_adjudication_version"),
)

adjudication_inputs = Table(
    "adjudication_inputs",
    metadata,
    key("adjudication_id", "adjudications", primary_key=True),
    key("submission_id", "evaluator_submissions", primary_key=True),
)

instance_reference_matches = Table(
    "instance_reference_matches",
    metadata,
    ident(),
    key("run_id", "analysis_runs"),
    Column("matching_algorithm_version", Text(), nullable=False),
    key("predicted_instance_id", "predicted_instances", nullable=True),
    key("reference_kernel_id", "reference_kernels", nullable=True),
    Column("match_status", Text(), nullable=False),
    Column("mask_iou", Float()),
    Column("created_at", stamp, nullable=False),
    check(
        "(match_status = 'matched' AND predicted_instance_id IS NOT NULL AND reference_kernel_id IS NOT NULL AND mask_iou IS NOT NULL) OR (match_status = 'unmatched_prediction' AND predicted_instance_id IS NOT NULL AND reference_kernel_id IS NULL AND mask_iou IS NULL) OR (match_status = 'unmatched_reference' AND predicted_instance_id IS NULL AND reference_kernel_id IS NOT NULL AND mask_iou IS NULL)",
        "ck_match_status_fields",
    ),
    check("mask_iou IS NULL OR (mask_iou >= 0 AND mask_iou <= 1)", "ck_match_iou_range"),
    *(
        Index(
            f"uq_match_run_version_{field}",
            "run_id",
            "matching_algorithm_version",
            field,
            unique=True,
            sqlite_where=text(f"{field} IS NOT NULL"),
            postgresql_where=text(f"{field} IS NOT NULL"),
        )
        for field in ("predicted_instance_id", "reference_kernel_id")
    ),
)
