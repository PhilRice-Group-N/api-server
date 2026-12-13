"""Explicit blinded evaluation wire models."""

from __future__ import annotations

from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ReferenceKernelCreate(StrictModel):
    image_pair_id: UUID
    canonical_kernel_index: int = Field(ge=1)
    bbox_x_min: int
    bbox_y_min: int
    bbox_x_max: int
    bbox_y_max: int
    grain_mask_rle: dict
    annotation_version: str


class AssignmentCreate(StrictModel):
    user_id: UUID
    evaluator_code: str
    image_pair_id: UUID
    assignment_kind: Literal["rating", "adjudication"]


class SubmissionCreate(StrictModel):
    assignment_id: UUID
    reference_kernel_id: UUID
    judgment: Literal["chalky", "not_chalky", "cannot_judge"]
    chalk_mask_status: Literal["provided", "empty_valid", "not_required", "cannot_judge"]
    chalk_mask_rle: dict | None = None
    grain_mask_rle: dict | None = None
    annotation_version: str


class AdjudicationCreate(StrictModel):
    assignment_id: UUID
    reference_kernel_id: UUID
    submission_ids: list[UUID]
    adjudicated_is_chalky: bool
    reference_chalk_rle: dict | None = None
    notes: str | None = None


class MatchItem(StrictModel):
    predicted_instance_id: UUID | None = None
    reference_kernel_id: UUID | None = None
    match_status: Literal["matched", "unmatched_prediction", "unmatched_reference"]
    mask_iou: float | None = None


class MatchImport(StrictModel):
    run_id: UUID
    matching_algorithm_version: str
    matches: list[MatchItem]


class BlindedKernel(StrictModel):
    id: UUID
    index: int
    bbox: tuple[int, int, int, int]
    grain_mask_rle: dict


class BlindedTask(StrictModel):
    assignment_id: UUID
    evaluator_code: str
    image_pair_id: UUID
    ai_labels_hidden: Literal[True] = True
    rgb_asset_url: str
    nir_asset_url: str | None
    reference_kernels: list[BlindedKernel]


class EvaluatorAssignment(StrictModel):
    assignment_id: UUID
    pair_id: UUID
    kind: Literal["rating", "adjudication"]
    status: Literal["assigned", "submitted"]


class EvaluatorAssignmentsPage(StrictModel):
    items: list[EvaluatorAssignment]
    next_after: str | None


class AdjudicationInput(StrictModel):
    submission_id: UUID
    judgment: str
    chalk_mask_status: str
    chalk_mask_rle: dict | None


class AdjudicationTask(StrictModel):
    assignment_id: UUID
    reference_kernel_id: UUID
    inputs: list[AdjudicationInput]


class IdResponse(StrictModel):
    id: UUID


class AgreementResponse(StrictModel):
    protocol_version: str
    rater_codes: tuple[str, str]
    n: int
    abstentions: int
    kappa: float | None
    submission_ids: list[UUID]
