"""Core-owned calibration and colour-order adapter checks."""

import pytest

from app.core_adapter.runtime import InferenceInputError, infer
from tests.test_inference_worker import FixturePredictor, FixtureRegistry, FixtureStorage


@pytest.mark.parametrize("expired", [False, True])
def test_paradigm_two_requires_core_calibrated_references(expired):
    context = {
        "quantification_paradigm": "paradigm_2_modular_nir",
        "calibration_profile_id": "test-only-calibration",
        "calibration": {
            "is_valid": True,
            "is_expired": expired,
            "px_per_mm": 1.0,
            "reprojection_rms_px": 0.2,
            "image_width_px": 16,
            "image_height_px": 16,
            "nir_chalky_polarity": "brighter",
        },
    }
    manifest = FixtureRegistry().resolve(None)
    with pytest.raises(InferenceInputError) as caught:
        infer(manifest, FixturePredictor(manifest), FixtureStorage().content, None, context)
    assert caught.value.code == "calibration_reference_unavailable"
