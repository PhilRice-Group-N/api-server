"""Human evaluation calls into the scientific core."""

from __future__ import annotations

from app.core_adapter.grainvision_results import kappa, validate_mask

__all__ = ["kappa", "mask_digest"]


def mask_digest(rle: dict, width: int, height: int) -> str:
    digest, actual_width, actual_height = validate_mask(rle)
    if (actual_width, actual_height) != (width, height):
        raise ValueError("mask_dimensions")
    return digest
