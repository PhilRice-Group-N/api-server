"""Blinded evaluation workflow and admissible match imports."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy.exc import IntegrityError

from app.core_adapter.evaluation import kappa, mask_digest
from app.repositories.evaluation import EvaluationRepository
from app.services.account_lifecycle import decode_cursor, encode_cursor


class EvaluationError(Exception):
    def __init__(
        self,
        code: str,
        status: int = 409,
        *,
        message: str | None = None,
        details: dict[str, object] | None = None,
    ) -> None:
        self.code = code
        self.status = status
        self.message = message
        self.details = details or {}


def _now():
    return datetime.now(UTC)


def _as_utc(value: datetime | str) -> datetime:
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    return value.astimezone(UTC)


def _rle(value: dict | None, pair: dict) -> tuple[str | None, str | None]:
    if value is None:
        return None, None
    canonical = {key: value[key] for key in ("size", "counts") if key in value}
    try:
        digest = mask_digest(canonical, pair["width_px"], pair["height_px"])
    except (TypeError, ValueError, KeyError) as exc:
        raise EvaluationError("invalid_mask", 422) from exc
    return json.dumps(canonical, sort_keys=True, separators=(",", ":")), digest


class EvaluationService:
    def __init__(self, factory, protocol: str | None) -> None:
        self.factory = factory
        self.protocol = protocol

    def _gate(self):
        if not self.protocol:
            raise EvaluationError("evaluation_protocol_not_approved")

    def _assignment(self, repo, user_id: UUID, assignment_id: UUID, kind: str):
        assignment = repo.one("evaluator_assignments", id=assignment_id)
        evaluator = repo.one("evaluators", id=assignment["evaluator_id"]) if assignment else None
        if (
            not assignment
            or not evaluator
            or evaluator["user_id"] != user_id
            or assignment["status"] == "withdrawn"
            or assignment["assignment_kind"] != kind
        ):
            raise EvaluationError("forbidden", 403)
        return assignment, evaluator

    def reference_kernel(self, body, actor):
        self._gate()
        with self.factory.begin() as session:
            repo = EvaluationRepository(session)
            pair = repo.pair_for_update(body.image_pair_id)
            if (
                not pair
                or body.bbox_x_min < 0
                or body.bbox_y_min < 0
                or body.bbox_x_max > pair["width_px"]
                or body.bbox_y_max > pair["height_px"]
                or body.bbox_x_min >= body.bbox_x_max
                or body.bbox_y_min >= body.bbox_y_max
            ):
                raise EvaluationError("invalid_reference_kernel", 422)
            if any(
                repo.one("analysis_runs", id=match["run_id"])["image_pair_id"] == pair["id"]
                for match in repo.all("instance_reference_matches")
            ):
                raise EvaluationError("match_import_conflict")
            if any(
                row["assignment_kind"] == "rating" and row["status"] == "submitted"
                for row in repo.all("evaluator_assignments", image_pair_id=pair["id"])
            ):
                raise EvaluationError("rating_submitted_conflict")
            value, digest = _rle(body.grain_mask_rle, pair)
            row_id = uuid4()
            try:
                repo.add(
                    "reference_kernels",
                    id=row_id,
                    image_pair_id=body.image_pair_id,
                    canonical_kernel_index=body.canonical_kernel_index,
                    bbox_x_min=body.bbox_x_min,
                    bbox_y_min=body.bbox_y_min,
                    bbox_x_max=body.bbox_x_max,
                    bbox_y_max=body.bbox_y_max,
                    grain_mask_rle=value,
                    grain_mask_rle_sha256=digest,
                    annotation_version=body.annotation_version,
                    created_by_user_id=actor,
                    created_at=_now(),
                )
            except IntegrityError as exc:
                raise EvaluationError("reference_kernel_conflict") from exc
            return {"id": row_id}

    def assignment(self, body, actor):
        self._gate()
        with self.factory.begin() as session:
            repo = EvaluationRepository(session)
            user = repo.one("users", id=body.user_id)
            if (
                not user
                or not user["is_active"]
                or user["role"] != "evaluator"
                or not repo.one("image_pairs", id=body.image_pair_id)
            ):
                raise EvaluationError("invalid_assignment", 422)
            role = "adjudicator" if body.assignment_kind == "adjudication" else "primary"
            evaluator = repo.one("evaluators", user_id=body.user_id)
            if evaluator and (
                evaluator["evaluator_role"] != role
                or evaluator["evaluator_code"] != body.evaluator_code
            ):
                raise EvaluationError("evaluator_role_conflict")
            if not evaluator:
                evaluator = {"id": uuid4()}
                try:
                    repo.add(
                        "evaluators",
                        id=evaluator["id"],
                        user_id=body.user_id,
                        evaluator_code=body.evaluator_code,
                        evaluator_role=role,
                        created_at=_now(),
                    )
                except IntegrityError as exc:
                    raise EvaluationError("evaluator_conflict") from exc
            others = repo.all(
                "evaluator_assignments",
                evaluator_id=evaluator["id"],
                image_pair_id=body.image_pair_id,
            )
            if others:
                raise EvaluationError("assignment_conflict")
            row_id = uuid4()
            try:
                repo.add(
                    "evaluator_assignments",
                    id=row_id,
                    evaluator_id=evaluator["id"],
                    image_pair_id=body.image_pair_id,
                    assignment_kind=body.assignment_kind,
                    protocol_version=self.protocol,
                    status="assigned",
                    assigned_by_user_id=actor,
                    assigned_at=_now(),
                    submitted_at=None,
                )
            except IntegrityError as exc:
                raise EvaluationError("assignment_conflict") from exc
            return {"id": row_id}

    def list_assignments(
        self, user_id: UUID, *, after: str | None = None, limit: int = 100
    ) -> dict:
        cursor: tuple[datetime, UUID] | None = None
        if after is not None:
            try:
                cursor = decode_cursor(after)
            except ValueError:
                raise EvaluationError(
                    "validation_error",
                    422,
                    message="Request validation failed.",
                    details={
                        "errors": [
                            {
                                "type": "value_error",
                                "loc": ["query", "after"],
                                "msg": "Invalid pagination cursor.",
                            }
                        ]
                    },
                ) from None
        with self.factory() as session:
            repo = EvaluationRepository(session)
            evaluator = repo.one("evaluators", user_id=user_id)
            if not evaluator:
                return {"items": [], "next_after": None}
            rows = repo.assignments_page(evaluator["id"], after=cursor, limit=limit)
            page = rows[:limit]
            next_after = (
                encode_cursor(_as_utc(page[-1]["assigned_at"]), page[-1]["id"])
                if len(rows) > limit and page
                else None
            )
            return {
                "items": [
                    {
                        "assignment_id": row["id"],
                        "pair_id": row["image_pair_id"],
                        "kind": row["assignment_kind"],
                        "status": row["status"],
                    }
                    for row in page
                ],
                "next_after": next_after,
            }

    def blinded(self, user_id, pair_id):
        with self.factory() as session:
            repo = EvaluationRepository(session)
            evaluator = repo.one("evaluators", user_id=user_id)
            assignments = (
                repo.all(
                    "evaluator_assignments", evaluator_id=evaluator["id"], image_pair_id=pair_id
                )
                if evaluator
                else []
            )
            assignment = next(
                (row for row in assignments if row["status"] != "withdrawn"),
                None,
            )
            if not assignment:
                raise EvaluationError("forbidden", 403)
            pair = repo.one("image_pairs", id=pair_id)
            kernels = sorted(
                repo.all("reference_kernels", image_pair_id=pair_id),
                key=lambda row: row["canonical_kernel_index"],
            )
            return {
                "assignment_id": assignment["id"],
                "evaluator_code": evaluator["evaluator_code"],
                "image_pair_id": pair_id,
                "ai_labels_hidden": True,
                "rgb_asset_url": f"/v1/evaluator/assets/{assignment['id']}/rgb",
                "nir_asset_url": f"/v1/evaluator/assets/{assignment['id']}/nir"
                if pair["nir_sha256"]
                else None,
                "reference_kernels": [
                    {
                        "id": row["id"],
                        "index": row["canonical_kernel_index"],
                        "bbox": (
                            row["bbox_x_min"],
                            row["bbox_y_min"],
                            row["bbox_x_max"],
                            row["bbox_y_max"],
                        ),
                        "grain_mask_rle": json.loads(row["grain_mask_rle"]),
                    }
                    for row in kernels
                ],
            }

    def asset_hash(self, user_id, assignment_id, kind):
        with self.factory() as session:
            repo = EvaluationRepository(session)
            current = repo.one("evaluator_assignments", id=assignment_id)
            kind_of_assignment = current["assignment_kind"] if current else "rating"
            assignment, _ = self._assignment(repo, user_id, assignment_id, kind_of_assignment)
            pair = repo.one("image_pairs", id=assignment["image_pair_id"])
            digest = pair[f"{kind}_sha256"]
            if not digest:
                raise EvaluationError("forbidden", 403)
            return digest

    def submission(self, user_id, body):
        with self.factory.begin() as session:
            repo = EvaluationRepository(session)
            repo.assignment_for_update(body.assignment_id)
            assignment, evaluator = self._assignment(repo, user_id, body.assignment_id, "rating")
            self._gate()
            if assignment["protocol_version"] != self.protocol:
                raise EvaluationError("protocol_version_conflict")
            repo.pair_for_update(assignment["image_pair_id"])
            kernel = repo.one("reference_kernels", id=body.reference_kernel_id)
            if not kernel or kernel["image_pair_id"] != assignment["image_pair_id"]:
                raise EvaluationError("forbidden", 403)
            if (body.chalk_mask_status == "provided") != (body.chalk_mask_rle is not None) or (
                body.judgment == "cannot_judge"
            ) != (body.chalk_mask_status == "cannot_judge"):
                raise EvaluationError("invalid_submission", 422)
            pair = repo.one("image_pairs", id=assignment["image_pair_id"])
            chalk, chalk_hash = _rle(body.chalk_mask_rle, pair)
            grain, grain_hash = _rle(body.grain_mask_rle, pair)
            row_id = uuid4()
            try:
                repo.add(
                    "evaluator_submissions",
                    id=row_id,
                    assignment_id=assignment["id"],
                    reference_kernel_id=kernel["id"],
                    evaluator_id=evaluator["id"],
                    judgment=body.judgment,
                    chalk_mask_status=body.chalk_mask_status,
                    chalk_mask_rle=chalk,
                    chalk_mask_rle_sha256=chalk_hash,
                    grain_mask_rle=grain,
                    grain_mask_rle_sha256=grain_hash,
                    annotation_version=body.annotation_version,
                    ai_labels_hidden=True,
                    submitted_at=_now(),
                )
            except IntegrityError as exc:
                raise EvaluationError("submission_conflict") from exc
            submitted = {
                row["reference_kernel_id"]
                for row in repo.all("evaluator_submissions", assignment_id=assignment["id"])
            }
            kernels = {row["id"] for row in repo.all("reference_kernels", image_pair_id=pair["id"])}
            if kernels and kernels <= submitted and assignment["status"] == "assigned":
                repo.set(
                    "evaluator_assignments",
                    assignment["id"],
                    status="submitted",
                    submitted_at=_now(),
                )
            return {"id": row_id}

    def _eligible(self, repo, assignment, evaluator, kernel_id):
        kernel = repo.one("reference_kernels", id=kernel_id)
        if not kernel or kernel["image_pair_id"] != assignment["image_pair_id"]:
            raise EvaluationError("forbidden", 403)
        all_assignments = {
            row["id"]: row
            for row in repo.all("evaluator_assignments", image_pair_id=assignment["image_pair_id"])
            if row["assignment_kind"] == "rating"
            and row["protocol_version"] == assignment["protocol_version"]
        }
        first = {}
        for row in sorted(
            repo.all("evaluator_submissions", reference_kernel_id=kernel_id),
            key=lambda row: (row["submitted_at"], str(row["id"])),
        ):
            if row["assignment_id"] in all_assignments:
                first.setdefault(row["evaluator_id"], row)
        if evaluator["id"] in first or any(
            row["evaluator_id"] == evaluator["id"]
            for row in repo.all("evaluator_submissions", reference_kernel_id=kernel_id)
        ):
            raise EvaluationError("forbidden", 403)
        if len(first) < 2:
            raise EvaluationError("insufficient_raters")
        return list(first.values())

    def adjudication_task(self, user_id, assignment_id, kernel_id):
        with self.factory() as session:
            repo = EvaluationRepository(session)
            assignment, evaluator = self._assignment(repo, user_id, assignment_id, "adjudication")
            inputs = self._eligible(repo, assignment, evaluator, kernel_id)
            return {
                "assignment_id": assignment_id,
                "reference_kernel_id": kernel_id,
                "inputs": [
                    {
                        "submission_id": row["id"],
                        "judgment": row["judgment"],
                        "chalk_mask_status": row["chalk_mask_status"],
                        "chalk_mask_rle": json.loads(row["chalk_mask_rle"])
                        if row["chalk_mask_rle"]
                        else None,
                    }
                    for row in inputs
                ],
            }

    def adjudication(self, user_id, body):
        with self.factory.begin() as session:
            repo = EvaluationRepository(session)
            assignment, evaluator = self._assignment(
                repo, user_id, body.assignment_id, "adjudication"
            )
            self._gate()
            if assignment["protocol_version"] != self.protocol:
                raise EvaluationError("protocol_version_conflict")
            inputs = self._eligible(repo, assignment, evaluator, body.reference_kernel_id)
            if len(body.submission_ids) != len(inputs) or set(body.submission_ids) != {
                row["id"] for row in inputs
            }:
                raise EvaluationError("invalid_adjudication_inputs", 422)
            pair = repo.one("image_pairs", id=assignment["image_pair_id"])
            rle, digest = _rle(body.reference_chalk_rle, pair)
            previous = sorted(
                repo.all("adjudications", reference_kernel_id=body.reference_kernel_id),
                key=lambda row: row["adjudication_version"],
            )
            row_id = uuid4()
            try:
                repo.add(
                    "adjudications",
                    id=row_id,
                    reference_kernel_id=body.reference_kernel_id,
                    adjudication_version=len(previous) + 1,
                    supersedes_adjudication_id=previous[-1]["id"] if previous else None,
                    adjudicator_evaluator_id=evaluator["id"],
                    adjudicated_is_chalky=body.adjudicated_is_chalky,
                    reference_chalk_rle=rle,
                    reference_chalk_rle_sha256=digest,
                    reference_grain_pixels=None,
                    reference_chalky_pixels=None,
                    reference_r_chalk=None,
                    notes=body.notes,
                    decided_at=_now(),
                )
                for row in inputs:
                    repo.add("adjudication_inputs", adjudication_id=row_id, submission_id=row["id"])
            except IntegrityError as exc:
                raise EvaluationError("adjudication_conflict") from exc
            return {"id": row_id}

    def agreement(self, protocol):
        self._gate()
        with self.factory() as session:
            repo = EvaluationRepository(session)
            assignments = [
                row
                for row in repo.all("evaluator_assignments")
                if row["protocol_version"] == protocol and row["assignment_kind"] == "rating"
            ]
            evaluators = {row["id"]: row for row in repo.all("evaluators")}
            grouped = {}
            for pair_id in {row["image_pair_id"] for row in assignments}:
                raters = sorted(
                    (row for row in assignments if row["image_pair_id"] == pair_id),
                    key=lambda row: evaluators[row["evaluator_id"]]["evaluator_code"],
                )
                for i, left in enumerate(raters):
                    for right in raters[i + 1 :]:
                        codes = (
                            evaluators[left["evaluator_id"]]["evaluator_code"],
                            evaluators[right["evaluator_id"]]["evaluator_code"],
                        )
                        bucket = grouped.setdefault(codes, {"valid": [], "abstentions": 0})
                        first = []
                        for assignment in (left, right):
                            by_kernel = {}
                            for row in sorted(
                                repo.all("evaluator_submissions", assignment_id=assignment["id"]),
                                key=lambda row: (row["submitted_at"], str(row["id"])),
                            ):
                                by_kernel.setdefault(row["reference_kernel_id"], row)
                            first.append(by_kernel)
                        for key in sorted(set(first[0]) & set(first[1]), key=str):
                            pair = (first[0][key], first[1][key])
                            if any(row["judgment"] == "cannot_judge" for row in pair):
                                bucket["abstentions"] += 1
                            else:
                                bucket["valid"].append(pair)
            return [
                {
                    "protocol_version": protocol,
                    "rater_codes": codes,
                    "n": len(bucket["valid"]),
                    "abstentions": bucket["abstentions"],
                    "kappa": kappa(
                        [a["judgment"] == "chalky" for a, _ in bucket["valid"]],
                        [b["judgment"] == "chalky" for _, b in bucket["valid"]],
                    )
                    if bucket["valid"]
                    else None,
                    "submission_ids": [row["id"] for pair in bucket["valid"] for row in pair],
                }
                for codes, bucket in sorted(grouped.items())
            ]

    def import_matches(self, body):
        self._gate()
        with self.factory.begin() as session:
            repo = EvaluationRepository(session)
            run = repo.one("analysis_runs", id=body.run_id)
            if not run or not repo.one("run_seals", run_id=body.run_id):
                raise EvaluationError("run_not_sealed", 422)
            pair = repo.one("image_pairs", id=run["image_pair_id"])
            capture = repo.one("capture_sessions", id=pair["session_id"])
            sample = repo.one("samples", id=capture["sample_id"])
            if pair["qc_status"] != "passed" or sample["is_pilot"]:
                raise EvaluationError("run_ineligible", 422)
            predicted = {row["id"] for row in repo.all("predicted_instances", run_id=body.run_id)}
            reference = {
                row["id"] for row in repo.all("reference_kernels", image_pair_id=pair["id"])
            }
            if not reference:
                raise EvaluationError("no_reference_kernels")
            seen_predicted, seen_reference = set(), set()
            for match in body.matches:
                pred, ref, status, iou = (
                    match.predicted_instance_id,
                    match.reference_kernel_id,
                    match.match_status,
                    match.mask_iou,
                )
                valid = (
                    (status == "matched" and pred and ref and iou is not None and 0 <= iou <= 1)
                    or (status == "unmatched_prediction" and pred and not ref and iou is None)
                    or (status == "unmatched_reference" and ref and not pred and iou is None)
                )
                if (
                    not valid
                    or (pred and (pred not in predicted or pred in seen_predicted))
                    or (ref and (ref not in reference or ref in seen_reference))
                ):
                    raise EvaluationError("invalid_match_import", 422)
                if pred:
                    seen_predicted.add(pred)
                if ref:
                    seen_reference.add(ref)
            if seen_predicted != predicted or seen_reference != reference:
                raise EvaluationError("incomplete_match_import", 422)
            try:
                for match in body.matches:
                    repo.add(
                        "instance_reference_matches",
                        id=uuid4(),
                        run_id=body.run_id,
                        matching_algorithm_version=body.matching_algorithm_version,
                        predicted_instance_id=match.predicted_instance_id,
                        reference_kernel_id=match.reference_kernel_id,
                        match_status=match.match_status,
                        mask_iou=match.mask_iou,
                        created_at=_now(),
                    )
            except IntegrityError as exc:
                raise EvaluationError("match_import_conflict") from exc
            return {"count": len(body.matches)}
