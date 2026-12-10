"""Capture QC port and deterministic non-genuine fixture implementation (BE-M2-03)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import BinaryIO, Protocol

from app.domain.capture_contract import QcStatus


class ProbeSummary(Protocol):
    """Minimal server-probed image attributes passed into Capture QC."""

    media_type: str
    format_name: str
    mode: str
    width_px: int
    height_px: int
    byte_size: int
    sha256: str


@dataclass(frozen=True, slots=True)
class QcResult:
    status: QcStatus
    report: dict[str, object]


class CaptureQcUnavailable(RuntimeError):
    """Image decoding or the genuine QC engine failed."""


class CaptureQcPort(Protocol):
    def evaluate(
        self,
        *,
        rgb: ProbeSummary,
        nir: ProbeSummary | None,
        capture_source: str,
        rgb_source: BinaryIO,
        nir_source: BinaryIO | None,
    ) -> QcResult: ...


class FixtureCaptureQc:
    """Deterministic non-genuine Capture QC fixture used before grainvision_core integration.

    Never returns ``passed``. Always marks ``genuine=False`` and ``qc_engine='fixture'``.
    """

    def evaluate(
        self,
        *,
        rgb: ProbeSummary,
        nir: ProbeSummary | None,
        capture_source: str,
        rgb_source: BinaryIO,
        nir_source: BinaryIO | None,
    ) -> QcResult:
        causes: list[str] = []
        if nir is None:
            status: QcStatus = "failed"
            causes.append("nir_missing")
        else:
            status = "flagged"
            causes.append("qc_not_evaluated")

        has_jpeg = rgb.media_type == "image/jpeg" or (
            nir is not None and nir.media_type == "image/jpeg"
        )
        if capture_source == "dataset_replay" and has_jpeg:
            causes.append("lossy_archival_jpeg")

        report: dict[str, object] = {
            "qc_engine": "fixture",
            "genuine": False,
            "causes": causes,
        }
        return QcResult(status=status, report=report)
