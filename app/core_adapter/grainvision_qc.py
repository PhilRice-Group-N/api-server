"""Adapter for the pinned grainvision_core Capture QC implementation."""

from __future__ import annotations

import threading
from typing import BinaryIO

import numpy as np
from PIL import Image

from app.core_adapter.capture_qc import CaptureQcUnavailable, ProbeSummary, QcResult

_CORE_SOURCE_COMMIT = "b517dd933fe6a8d248ae417dfc4ee2ca38b5759b"
_THRESHOLDS: dict[str, float | str] = {
    "min_laplacian_var": 12.0,
    "max_clipped_high_frac": 0.25,
    "max_clipped_low_frac": 0.98,
    "status": "provisional",
    "basis": "L1 ai-model#3; pending physical rig and REC-1 optics approval",
}
_UNSUPPORTED_NIR_MODES = frozenset({"I;16", "I;16B", "I;16L", "I"})


class GrainvisionCoreCaptureQc:
    """Evaluate a pair with one bounded genuine QC engine instance."""

    def __init__(self, max_concurrency: int = 2) -> None:
        try:
            import grainvision_core  # noqa: TID251
        except ImportError as exc:
            raise RuntimeError(
                "Capture QC engine 'grainvision_core' is configured but cannot be imported"
            ) from exc
        self._core = grainvision_core
        self._slots = threading.BoundedSemaphore(max_concurrency)

    def evaluate(
        self,
        *,
        rgb: ProbeSummary,
        nir: ProbeSummary | None,
        capture_source: str,
        rgb_source: BinaryIO,
        nir_source: BinaryIO | None,
    ) -> QcResult:
        lossy = capture_source == "dataset_replay" and (
            rgb.media_type == "image/jpeg" or (nir is not None and nir.media_type == "image/jpeg")
        )
        report: dict[str, object] = {
            "qc_engine": "grainvision_core",
            "genuine": True,
            "core_version": self._core.__version__,
            "core_source_commit": _CORE_SOURCE_COMMIT,
            "core_function": "grainvision_core.qc.evaluate_capture_qc",
            "require_nir": True,
            "thresholds": dict(_THRESHOLDS),
        }
        if nir is not None and nir.mode in _UNSUPPORTED_NIR_MODES:
            causes = ["qc_not_evaluated", "unsupported_nir_bit_depth"]
            if lossy:
                causes.append("lossy_archival_jpeg")
            report.update(
                genuine=False, evaluated=False, core_flags=[], causes=causes, metrics=None
            )
            return QcResult(status="flagged", report=report)

        with self._slots:
            try:
                with Image.open(rgb_source) as image:
                    rgb_bgr = np.asarray(image.convert("RGB"), dtype=np.uint8)[:, :, ::-1]
                nir_input = None
                if nir_source is not None:
                    with Image.open(nir_source) as image:
                        if nir is not None and nir.mode == "L":
                            nir_input = np.asarray(image, dtype=np.uint8)
                        else:
                            nir_input = np.asarray(image.convert("RGB"), dtype=np.uint8)[:, :, ::-1]
                result = self._core.qc.evaluate_capture_qc(
                    rgb_bgr,
                    nir_input,
                    require_nir=True,
                    min_laplacian_var=12.0,
                    max_clipped_high_frac=0.25,
                    max_clipped_low_frac=0.98,
                )
                del rgb_bgr, nir_input
            except Exception as exc:
                raise CaptureQcUnavailable("Capture QC evaluation is unavailable") from exc

        core_flags = list(result.flags)
        causes = ["nir_missing" if flag == "missing_nir" else flag for flag in core_flags]
        status = "passed" if result.passed else "failed"
        if lossy:
            causes.append("lossy_archival_jpeg")
            if result.passed:
                status = "flagged"
        report.update(
            core_flags=core_flags,
            causes=causes,
            metrics={
                "laplacian_var_rgb": result.laplacian_var_rgb,
                "laplacian_var_nir": result.laplacian_var_nir,
                "clipped_high_frac_rgb": result.clipped_high_frac_rgb,
                "clipped_low_frac_rgb": result.clipped_low_frac_rgb,
                "clipped_high_frac_nir": result.clipped_high_frac_nir,
            },
        )
        return QcResult(status=status, report=report)
