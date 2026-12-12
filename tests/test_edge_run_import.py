"""Fail-closed run envelope checks until core exposes manifest validation."""

import json
from uuid import uuid4

import pytest

from app.core_adapter.grainvision_results import (
    RunManifestValidatorUnavailable,
    validate_run_manifest,
)
from app.domain.sync_contract import canonical_event, event_digest
from app.schemas.edge import EdgeSyncRequest


def test_run_digest_accepts_finite_float_and_rejects_nonfinite():
    payload = {"run_id": str(uuid4()), "score": 0.5}
    assert event_digest("analysis_run_upload", payload) == event_digest(
        "analysis_run_upload",
        json.loads(canonical_event("analysis_run_upload", payload))["payload"],
    )
    with pytest.raises(ValueError):
        event_digest("analysis_run_upload", {"score": float("nan")})


def test_core_manifest_dependency_fails_closed():
    with pytest.raises(RunManifestValidatorUnavailable) as exc:
        validate_run_manifest({})
    assert exc.value.code == "grainvision_core_run_manifest_validator_missing"


def test_run_event_cannot_use_capture_payload():
    with pytest.raises(ValueError):
        EdgeSyncRequest.model_validate(
            {
                "event_type": "analysis_run_upload",
                "idempotency_key": "k",
                "payload_sha256": "a" * 64,
                "payload": {},
            }
        )
