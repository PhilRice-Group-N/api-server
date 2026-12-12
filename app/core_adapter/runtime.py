"""Core runtime boundary for model identity and inference."""

from __future__ import annotations

import dataclasses
import math
from pathlib import Path

from grainvision_core import encode_coco_rle  # noqa: TID251
from grainvision_core.contracts import compute_config_sha256  # noqa: TID251
from grainvision_core.quantification import (  # noqa: TID251
    Paradigm2Config,
    quantify_paradigm_1,
    quantify_paradigm_2,
)
from grainvision_core.registration import (  # noqa: TID251
    CalibrationProfile as CoreCalibrationProfile,
)
from grainvision_core.registration import register_nir_to_rgb_ecc  # noqa: TID251
from grainvision_core.runtime import (  # noqa: TID251
    ModelArmManifest,
    OnnxArmPredictor,
    compute_artifact_identity_sha256,
    fuse_model_c_dual_branch,
)


class InferenceInputError(ValueError):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def requires_nir(manifest) -> bool:
    return manifest.model_arm in ("B_nir", "C_dual_branch", "D_4ch_early_fusion")


def validate_calibration_reference(calibration: dict | None, profile_id: str | None):
    if calibration is None or not calibration["is_valid"]:
        raise InferenceInputError("calibration_invalid")
    profile = CoreCalibrationProfile(
        profile_id=profile_id,
        px_per_mm=calibration["px_per_mm"],
        reprojection_rms_px=calibration["reprojection_rms_px"],
        expected_width_px=calibration["image_width_px"],
        expected_height_px=calibration["image_height_px"],
        nir_chalky_polarity=calibration["nir_chalky_polarity"],
        is_expired=calibration["is_expired"],
        clear_ref_intensity=None,
        chalky_ref_intensity=None,
    )
    try:
        return Paradigm2Config.from_profile(profile)
    except ValueError as exc:
        raise InferenceInputError("calibration_reference_unavailable") from exc


def model_manifest(row, primary: Path, secondary: Path | None = None) -> ModelArmManifest:
    names = row.class_map_json.get("class_names")
    kwargs = {"class_names": tuple(names)} if names else {}
    return ModelArmManifest(
        model_family=row.family,
        model_arm=row.arm_code,
        model_version=row.version_tag,
        primary_onnx_path=primary,
        primary_sha256=row.sha256,
        secondary_onnx_path=secondary,
        secondary_sha256=row.secondary_sha256,
        input_size=row.input_size,
        **kwargs,
    )


# Job runtime_config keys the backend can apply to the core predictor manifest.
_THRESHOLD_KEYS = ("conf_threshold", "nms_iou_threshold")


def apply_runtime_config(manifest, runtime_config, config_sha256: str):
    """Verify the job's config digest with core and apply its predictor thresholds.

    Unknown keys, a different input size or out-of-range thresholds fail explicitly
    instead of being ignored, so sealed provenance matches what the predictor ran with.
    """
    if not isinstance(runtime_config, dict):
        raise InferenceInputError("runtime_config_unsupported")
    if compute_config_sha256(runtime_config) != config_sha256:
        raise InferenceInputError("runtime_config_hash_mismatch")
    config = {key: value for key, value in runtime_config.items() if key != "config_sha256"}
    if set(config) - {*_THRESHOLD_KEYS, "input_size"}:
        raise InferenceInputError("runtime_config_unsupported")
    if "input_size" in config and config["input_size"] != manifest.input_size:
        raise InferenceInputError("runtime_config_unsupported")
    thresholds = {}
    for key in _THRESHOLD_KEYS:
        if key in config:
            value = config[key]
            if (
                isinstance(value, bool)
                or not isinstance(value, int | float)
                or not math.isfinite(value)
                or not 0.0 < value <= 1.0
            ):
                raise InferenceInputError("runtime_config_unsupported")
            thresholds[key] = float(value)
    return dataclasses.replace(manifest, **thresholds) if thresholds else manifest


__all__ = [
    "OnnxArmPredictor",
    "Paradigm2Config",
    "InferenceInputError",
    "apply_runtime_config",
    "compute_artifact_identity_sha256",
    "compute_config_sha256",
    "encode_coco_rle",
    "fuse_model_c_dual_branch",
    "model_manifest",
    "quantify_paradigm_1",
    "quantify_paradigm_2",
    "register_nir_to_rgb_ecc",
]


def infer(manifest, predictor, rgb_bytes: bytes, nir_bytes: bytes | None, context: dict):
    """Run core registration, prediction and quantification; return publisher-shaped plain data."""
    from importlib.metadata import version
    from io import BytesIO

    import numpy as np
    import onnxruntime
    from PIL import Image

    with Image.open(BytesIO(rgb_bytes)) as image:
        rgb = np.asarray(image.convert("RGB"), dtype=np.uint8)
    bgr = rgb[:, :, ::-1]
    nir = None
    if nir_bytes is not None:
        with Image.open(BytesIO(nir_bytes)) as image:
            nir = np.asarray(image.convert("L"), dtype=np.uint8)
    if requires_nir(manifest) and nir is None:
        raise InferenceInputError("input_channel_mismatch")
    registration = register_nir_to_rgb_ecc(bgr, nir) if nir is not None else None
    aligned = (
        registration.aligned_nir if registration and registration.status == "converged" else None
    )
    if manifest.model_arm == "A_rgb":
        predictions = predictor.predict(rgb)
        nir_predictions = []
    elif manifest.model_arm == "B_nir":
        # Predict on NIR registered into RGB coordinates so masks share the overlap frame.
        if aligned is None:
            raise InferenceInputError("registration_failed")
        predictions = predictor.predict(np.repeat(aligned[:, :, None], 3, axis=2))
        nir_predictions = []
    elif manifest.model_arm == "D_4ch_early_fusion":
        if aligned is None:
            raise InferenceInputError("registration_failed")
        predictions = predictor.predict(np.dstack((rgb, aligned)))
        nir_predictions = []
    else:
        if aligned is None:
            raise InferenceInputError("registration_failed")
        predictions, nir_predictions = predictor.predict_dual_branch(
            rgb, np.repeat(aligned[:, :, None], 3, axis=2)
        )
    parents = [item for item in predictions if item.class_name != "chalky_region"]
    children = [item for item in predictions if item.class_name == "chalky_region"]
    status = registration.status if registration else "not_required_rgb_only"
    overlap = registration.valid_overlap_mask if registration else None
    paradigm = context["quantification_paradigm"]
    if manifest.model_arm == "C_dual_branch" and paradigm == "paradigm_1_end_to_end":
        nir_parents = [item for item in nir_predictions if item.class_name != "chalky_region"]
        nir_children = [item for item in nir_predictions if item.class_name == "chalky_region"]
        outcomes, _ = fuse_model_c_dual_branch(
            [item.mask for item in parents],
            [item.class_name for item in parents],
            [item.mask for item in nir_parents],
            [item.mask for item in nir_children],
            [item.confidence for item in nir_children],
            registration_status=status,
            valid_overlap_mask=overlap,
        )
    elif paradigm == "paradigm_1_end_to_end":
        outcomes = quantify_paradigm_1(
            [item.mask for item in parents],
            [item.class_name for item in parents],
            [item.mask for item in children],
            [item.confidence for item in children],
            registration_status=status,
            nir_present=nir is not None,
            requires_nir=manifest.model_arm != "A_rgb",
            valid_overlap_mask=overlap,
        )
    elif paradigm == "paradigm_2_modular_nir":
        calibration = context.get("calibration")
        config = validate_calibration_reference(calibration, context["calibration_profile_id"])
        outcomes = quantify_paradigm_2(
            [item.mask for item in parents],
            [item.class_name for item in parents],
            aligned,
            config,
            registration_status=status,
            valid_overlap_mask=overlap,
        )
    else:
        raise InferenceInputError("quantification_unsupported")
    common = dict(
        run_id=context["run_id"],
        sample_id=context["sample_id"],
        session_id=context["session_id"],
        image_pair_id=context["image_pair_id"],
        cultivar_code=context.get("cultivar_code"),
        dataset_version=context.get("dataset_version"),
        capture_source=context["capture_source"],
        inference_location=context["inference_location"],
        hardware_profile=context["hardware_profile"],
        ai_core_version=version("grainvision-core"),
        model_family=manifest.model_family,
        model_arm=manifest.model_arm,
        model_version=manifest.model_version,
        model_artifact_sha256=manifest.primary_sha256,
        secondary_artifact_sha256=manifest.secondary_sha256,
        runtime_config=dict(
            backend="onnxruntime",
            precision=context["precision"],
            input_size=manifest.input_size,
            conf_threshold=getattr(manifest, "conf_threshold", None),
            nms_iou_threshold=getattr(manifest, "nms_iou_threshold", None),
            config_sha256=context["config_sha256"],
        ),
        quantification_paradigm=paradigm,
        registration_status=status,
        registration_residual_px=registration.registration_residual_px if registration else None,
        residual_measurement_source=registration.residual_measurement_source
        if registration
        else None,
        ecc_correlation=registration.ecc_correlation if registration else None,
        calibration_profile_id=context.get("calibration_profile_id"),
        calibration_valid=bool((context.get("calibration") or {}).get("is_valid")),
        px_per_mm=(context.get("calibration") or {}).get("px_per_mm"),
    )
    kernels = []
    for index, (parent, outcome) in enumerate(zip(parents, outcomes, strict=True), 1):
        values = {key: value for key, value in vars(outcome).items() if key != "clipped_chalk_mask"}
        kernels.append(
            {
                **common,
                **values,
                "kernel_id": f"{context['run_id']}:k{index}",
                "kernel_index": index,
                "grain_class": parent.class_name,
                "confidence_grain": parent.confidence,
                "bbox_xyxy_px": parent.bbox_xyxy_px,
                "grain_mask_rle": encode_coco_rle(parent.mask),
                "clipped_chalk_rle": encode_coco_rle(outcome.clipped_chalk_mask)
                if outcome.clipped_chalk_mask is not None
                else None,
            }
        )
    instances = [
        {
            "class_code": item.class_name,
            "mask_rle": encode_coco_rle(item.mask),
            "bbox_xyxy_px": item.bbox_xyxy_px,
            "confidence": item.confidence,
        }
        for item in (*predictions, *nir_predictions)
    ]
    manifest_data = {
        "grainvision_core_version": version("grainvision-core"),
        "onnxruntime_version": onnxruntime.__version__,
        "artifact_identity_sha256": context["artifact_identity_sha256"],
        "primary_sha256": manifest.primary_sha256,
        "secondary_sha256": manifest.secondary_sha256,
        "config_sha256": context["config_sha256"],
        "rgb_sha256": context["rgb_sha256"],
        "nir_sha256": context["nir_sha256"],
        "inference_location": context["inference_location"],
        "worker_lease_id": context["worker_lease_id"],
        "lease_generation": context["lease_generation"],
        "attempt": context["attempt"],
    }
    return manifest_data, kernels, instances
