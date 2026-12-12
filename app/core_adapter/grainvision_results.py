"""Only backend import boundary for core-owned result contracts and serialization."""

from __future__ import annotations

import hashlib
from typing import Any, get_args

from grainvision_core import (  # noqa: TID251
    GV_KERNEL_SCHEMA_VERSION,
    KernelMeasurementRecord,
    canonical_json_bytes,
    canonical_sha256,
    compute_cohens_kappa,
    compute_sample_summary,
    decode_coco_rle,
    encode_coco_rle,
    serialize_projected_csv,
    sweep_thresholds_040_060,
)

__all__ = [
    "GV_KERNEL_SCHEMA_VERSION",
    "decode_coco_rle",
    "encode_coco_rle",
    "sample_summary",
    "seal_payload",
    "sweep",
    "validate_mask",
    "validate_record",
    "measurement_validities",
]


def measurement_validities() -> frozenset[str]:
    return frozenset(
        get_args(KernelMeasurementRecord.model_fields["measurement_validity"].annotation)
    )


def validate_record(value: dict[str, Any]) -> KernelMeasurementRecord:
    return KernelMeasurementRecord.model_validate(value)


def seal_payload(
    manifest: dict[str, Any],
    records: list[KernelMeasurementRecord],
    instances: list[dict[str, Any]],
) -> tuple[bytes, bytes, str, str]:
    payload = {
        "manifest": manifest,
        "kernels": [record.model_dump(mode="json") for record in records],
        "predicted_instances": instances,
    }
    json_bytes = canonical_json_bytes(payload)
    csv_bytes = serialize_projected_csv(records).encode("utf-8")
    return json_bytes, csv_bytes, canonical_sha256(payload), hashlib.sha256(csv_bytes).hexdigest()


def validate_mask(rle: dict[str, Any], *, max_chars: int = 65536) -> tuple[str, int, int]:
    canonical = canonical_json_bytes(rle)
    if len(canonical) > max_chars:
        raise ValueError("mask_too_large")
    size = rle.get("size")
    if (
        not isinstance(size, list)
        or len(size) != 2
        or any(type(n) is not int or n <= 0 for n in size)
    ):
        raise ValueError("invalid_mask")
    decode_coco_rle(rle, expected_size=(size[0], size[1]))
    return canonical_sha256(rle), size[1], size[0]


def sweep(run_id: str, records: list[KernelMeasurementRecord]):
    return sweep_thresholds_040_060(run_id, records)


def sample_summary(records: list[KernelMeasurementRecord]):
    return compute_sample_summary(records)


class RunManifestValidatorUnavailable(ValueError):
    code = "grainvision_core_run_manifest_validator_missing"


class RunScienceRejected(ValueError):
    code = "scientific_validation_failed"


def validate_run_science(
    manifest: dict[str, Any], kernels: list[dict[str, Any]], summary: dict[str, Any]
) -> None:
    """Fail closed until grainvision_core validates run manifests and summaries."""
    raise RunManifestValidatorUnavailable("grainvision_core run-manifest validator missing")


def kappa(left: list[bool], right: list[bool]) -> float | None:
    return compute_cohens_kappa(left, right)
