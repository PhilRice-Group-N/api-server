"""Provisional core-owned result contract vectors through persistence and exports."""

import csv
import hashlib
import io
import json
import re
from pathlib import Path

import pytest
from sqlalchemy import inspect, select

from app.core_adapter.grainvision_results import (
    decode_coco_rle,
    encode_coco_rle,
    measurement_validities,
    sample_summary,
    validate_mask,
    validate_record,
)
from app.models.results import KernelMeasurement, RunSeal
from app.services.result_publisher import PublishPayload, build_publish
from tests.test_job_queue import enqueue
from tests.test_result_publisher import _payload

pytest_plugins = ("tests.test_job_queue",)

_CONTRACT = json.loads((Path(__file__).parent / "contracts/results-provisional.json").read_text())


def _variants(claimed, env):
    boundary = dict(_payload(claimed, env).kernels[0])
    zero = json.loads(json.dumps(boundary))
    zero.update(
        kernel_id=f"{claimed.run_id}:zero",
        kernel_index=2,
        chalky_pixels=0,
        chalky_component_count=0,
        r_chalk=0.0,
        is_chalky_at_050=False,
        is_exact_zero=True,
        exploratory_severity_band="trace_or_clear",
        is_borderline_040_060=False,
    )
    invalid = json.loads(json.dumps(boundary))
    invalid.update(
        kernel_id=f"{claimed.run_id}:invalid",
        kernel_index=3,
        measurement_validity="invalid_geometry",
        invalid_reason="empty_mask",
        grain_pixels=0,
        chalky_pixels=None,
        chalky_component_count=None,
        r_chalk=None,
        is_chalky_at_050=None,
        is_exact_zero=None,
        exploratory_severity_band=None,
        is_borderline_040_060=None,
        clipped_chalk_rle=None,
    )
    excluded = json.loads(json.dumps(invalid))
    excluded.update(
        kernel_id=f"{claimed.run_id}:excluded",
        kernel_index=4,
        grain_class="foreign_matter",
        is_eligible_for_chalkiness=False,
        measurement_validity="excluded_class",
        invalid_reason="excluded_class",
    )
    return [boundary, zero, invalid, excluded]


def test_core_partition_denominators_and_exact_boundary(queue_env):
    enqueue(queue_env)
    claimed = queue_env[1].claim_next("worker")
    records = [validate_record(value) for value in _variants(claimed, queue_env)]
    summary = sample_summary(records)
    assert _CONTRACT["partition"] == ["eligible_valid", "eligible_invalid", "excluded"]
    assert (
        summary.detected_count,
        summary.eligible_kernel_count,
        summary.eligible_valid_kernel_count,
        summary.invalid_kernel_count,
        summary.excluded_kernel_count,
    ) == (4, 3, 2, 1, 1)
    assert summary.count_chalky_pct == 50.0
    assert summary.area_weighted_chalky_pct == 25.0
    assert (
        records[0].is_chalky_at_050 is True
        and records[0].r_chalk == _CONTRACT["boundary_threshold"]
    )


def test_db_validity_literals_match_core(queue_env):
    engine = queue_env[0]
    checks = inspect(engine).get_check_constraints(
        "kernel_measurements", schema="gv" if engine.dialect.name == "postgresql" else None
    )
    expression = next(check["sqltext"] for check in checks if check["name"] == "ck_kernel_validity")
    assert set(re.findall(r"'([^']+)'", expression)) == measurement_validities()


@pytest.mark.parametrize("validity", sorted(measurement_validities() - {"valid"}))
def test_publish_each_nonvalid_core_validity(queue_env, validity):
    enqueue(queue_env)
    engine, queue = queue_env[:2]
    claimed = queue.claim_next("worker")
    record = _variants(claimed, queue_env)[3 if validity == "excluded_class" else 2]
    record = {**record, "kernel_index": 1, "measurement_validity": validity}
    assert queue.complete(
        claimed, build_publish(PublishPayload(claimed.run_id, {"fixture": "provisional"}, [record]))
    )
    with engine.connect() as conn:
        assert (
            conn.execute(
                select(KernelMeasurement.measurement_validity).where(
                    KernelMeasurement.run_id == claimed.run_id
                )
            ).scalar_one()
            == validity
        )
        assert (
            conn.execute(
                select(RunSeal.run_id).where(RunSeal.run_id == claimed.run_id)
            ).scalar_one()
            == claimed.run_id
        )


def test_db_json_csv_json_zero_null_and_rle(queue_env):
    enqueue(queue_env)
    engine, queue = queue_env[:2]
    claimed = queue.claim_next("worker")
    variants = _variants(claimed, queue_env)
    assert queue.complete(
        claimed, build_publish(PublishPayload(claimed.run_id, {"fixture": "provisional"}, variants))
    )
    with engine.connect() as conn:
        records = (
            conn.execute(
                select(KernelMeasurement.record_json)
                .where(KernelMeasurement.run_id == claimed.run_id)
                .order_by(KernelMeasurement.kernel_index)
            )
            .scalars()
            .all()
        )
        seal = conn.execute(
            select(RunSeal.json_bytes, RunSeal.csv_bytes, RunSeal.json_sha256).where(
                RunSeal.run_id == claimed.run_id
            )
        ).one()
    json_records = json.loads(seal.json_bytes)["kernels"]
    csv_records = list(csv.DictReader(io.StringIO(seal.csv_bytes.decode())))
    assert records == json_records
    assert csv_records[1]["r_chalk"] == "0.0"
    assert csv_records[2]["r_chalk"] == ""
    csv_json = json.loads(json.dumps(csv_records))
    assert float(csv_json[1]["r_chalk"]) == json_records[1]["r_chalk"] == 0.0
    assert csv_json[2]["r_chalk"] == "" and json_records[2]["r_chalk"] is None
    for record in json_records:
        mask = record["grain_mask_rle"]
        if mask is None:
            continue
        digest, width, height = validate_mask(mask)
        decoded = decode_coco_rle(mask, expected_size=(height, width))
        assert encode_coco_rle(decoded) == mask
        assert (height, width) == tuple(mask["size"])
        assert len(digest) == 64
    assert hashlib.sha256(seal.json_bytes).hexdigest() == seal.json_sha256
