"""Synthetic verification of the pinned Capture QC adapter."""

from __future__ import annotations

import io
import json
import sys

import numpy as np
import pytest
from PIL import Image
from pydantic import ValidationError
from sqlalchemy import Engine, select

from app.config import Settings
from app.core_adapter import FixtureCaptureQc, GrainvisionCoreCaptureQc
from app.db.capture import CaptureUnitOfWorkFactory
from app.domain.identity_contract import Principal
from app.main import create_app
from app.models.capture import Asset, ImagePair
from app.schemas.capture import PairMetadataIn
from app.services.assets import AssetService
from app.services.image_probe import ProbeResult
from app.services.pair_ingest import PairIngestError, PairIngestService
from app.storage.local_fs import LocalFsBlobStore
from tests.capture_support import seed_device, seed_sample, seed_session, seed_users

pytest_plugins = ("tests.capture_support", "tests.test_pair_routes")


def _image(array: np.ndarray, *, fmt: str = "PNG", mode: str | None = None) -> bytes:
    output = io.BytesIO()
    Image.fromarray(array, mode=mode).save(output, format=fmt)
    return output.getvalue()


def _probe(data: bytes, *, mode: str, fmt: str = "PNG") -> ProbeResult:
    image = Image.open(io.BytesIO(data))
    return ProbeResult(
        media_type="image/jpeg" if fmt == "JPEG" else "image/png",
        format_name=fmt,
        mode=mode,
        width_px=image.width,
        height_px=image.height,
        byte_size=len(data),
        sha256="a" * 64,
    )


def _evaluate(
    qc: GrainvisionCoreCaptureQc,
    rgb_data: bytes,
    nir_data: bytes | None,
    *,
    nir_mode: str = "L",
    rgb_fmt: str = "PNG",
    source: str = "pi5_conveyor_v2",
):
    return qc.evaluate(
        rgb=_probe(rgb_data, mode="RGB", fmt=rgb_fmt),
        nir=_probe(nir_data, mode=nir_mode) if nir_data is not None else None,
        capture_source=source,
        rgb_source=io.BytesIO(rgb_data),
        nir_source=io.BytesIO(nir_data) if nir_data is not None else None,
    )


def _sharp() -> tuple[np.ndarray, np.ndarray]:
    rng = np.random.default_rng(11)
    return (
        rng.integers(20, 236, size=(64, 64, 3), dtype=np.uint8),
        rng.integers(20, 236, size=(64, 64), dtype=np.uint8),
    )


def test_rgb_and_nir_array_order_and_thresholds(monkeypatch: pytest.MonkeyPatch) -> None:
    """synthetic adapter verification, not physical-capture evidence."""
    qc = GrainvisionCoreCaptureQc()
    original = qc._core.qc.evaluate_capture_qc
    seen = []

    def spy(rgb_bgr, nir_gray, **kwargs):
        seen.append((rgb_bgr.copy(), nir_gray.copy(), kwargs))
        return original(rgb_bgr, nir_gray, **kwargs)

    monkeypatch.setattr(qc._core.qc, "evaluate_capture_qc", spy)
    rgb, nir = _sharp()
    rgb_data = _image(rgb)
    nir_data = _image(nir)
    result = _evaluate(qc, rgb_data, nir_data)
    assert result.status == "passed"
    assert result.report["genuine"] is True
    assert result.report["qc_engine"] == "grainvision_core"
    assert result.report["core_version"] == "0.1.0"
    assert result.report["metrics"] is not None
    assert np.array_equal(seen[0][0], rgb[:, :, ::-1])
    assert np.array_equal(seen[0][1], nir)
    assert seen[0][0].dtype == seen[0][1].dtype == np.uint8
    assert seen[0][2] == {
        "require_nir": True,
        "min_laplacian_var": 12.0,
        "max_clipped_high_frac": 0.25,
        "max_clipped_low_frac": 0.98,
    }

    legacy = np.random.default_rng(12).integers(20, 236, size=(64, 64, 3), dtype=np.uint8)
    _evaluate(qc, rgb_data, _image(legacy), nir_mode="RGB")
    assert np.array_equal(seen[1][1], legacy[:, :, ::-1])


def test_failures_missing_nir_and_jpeg_replay() -> None:
    """synthetic adapter verification, not physical-capture evidence."""
    qc = GrainvisionCoreCaptureQc()
    sharp_rgb, sharp_nir = _sharp()
    sharp = _image(sharp_rgb)
    nir = _image(sharp_nir)
    missing = _evaluate(qc, sharp, None)
    assert missing.status == "failed"
    assert missing.report["core_flags"] == ["missing_nir"]
    assert missing.report["causes"] == ["nir_missing"]

    uniform_rgb = _image(np.full((64, 64, 3), 100, dtype=np.uint8))
    uniform_nir = _image(np.full((64, 64), 100, dtype=np.uint8))
    blurry = _evaluate(qc, uniform_rgb, uniform_nir)
    assert blurry.status == "failed"
    assert "rgb_blurry" in blurry.report["causes"]
    assert "nir_blurry" in blurry.report["causes"]

    white_rgb = _image(np.full((64, 64, 3), 255, dtype=np.uint8))
    white_nir = _image(np.full((64, 64), 255, dtype=np.uint8))
    overexposed = _evaluate(qc, white_rgb, white_nir)
    assert "rgb_overexposed" in overexposed.report["causes"]
    assert "nir_overexposed" in overexposed.report["causes"]

    jpeg = _image(sharp_rgb, fmt="JPEG")
    replay_pass = _evaluate(qc, jpeg, nir, rgb_fmt="JPEG", source="dataset_replay")
    assert replay_pass.status == "flagged"
    assert replay_pass.report["causes"] == ["lossy_archival_jpeg"]
    replay_fail = _evaluate(qc, jpeg, uniform_nir, rgb_fmt="JPEG", source="dataset_replay")
    assert replay_fail.status == "failed"
    assert replay_fail.report["causes"][-1] == "lossy_archival_jpeg"


def test_16bit_nir_skips_core_and_fixture_is_non_genuine(monkeypatch: pytest.MonkeyPatch) -> None:
    """synthetic adapter verification, not physical-capture evidence."""
    qc = GrainvisionCoreCaptureQc()

    def forbidden(*args, **kwargs):
        raise AssertionError("core must not be called")

    monkeypatch.setattr(qc._core.qc, "evaluate_capture_qc", forbidden)
    rgb, _ = _sharp()
    rgb_data = _image(rgb)
    nir_16 = _image(np.full((64, 64), 1000, dtype=np.uint16))
    result = _evaluate(qc, rgb_data, nir_16, nir_mode="I;16")
    assert result.status == "flagged"
    assert result.report["genuine"] is False
    assert result.report["evaluated"] is False
    assert result.report["core_flags"] == []
    assert result.report["metrics"] is None
    assert result.report["causes"] == ["qc_not_evaluated", "unsupported_nir_bit_depth"]
    replay = _evaluate(
        qc,
        _image(rgb, fmt="JPEG"),
        nir_16,
        nir_mode="I;16",
        rgb_fmt="JPEG",
        source="dataset_replay",
    )
    assert replay.report["causes"] == [
        "qc_not_evaluated",
        "unsupported_nir_bit_depth",
        "lossy_archival_jpeg",
    ]
    fixture = FixtureCaptureQc().evaluate(
        rgb=_probe(rgb_data, mode="RGB"),
        nir=_probe(nir_16, mode="I;16"),
        capture_source="pi5_conveyor_v2",
        rgb_source=io.BytesIO(),
        nir_source=None,
    )
    assert fixture.status == "flagged"
    assert fixture.report == {
        "qc_engine": "fixture",
        "genuine": False,
        "causes": ["qc_not_evaluated"],
    }


def test_missing_core_fails_startup_and_prod_rejects_fixture(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """synthetic adapter verification, not physical-capture evidence."""
    monkeypatch.setitem(sys.modules, "grainvision_core", None)
    with pytest.raises(RuntimeError, match="cannot be imported"):
        create_app(Settings(_env_file=None, env="test", capture_qc_engine="grainvision_core"))
    with pytest.raises(ValidationError, match="Unsafe prod configuration"):
        Settings(
            _env_file=None,
            env="prod",
            database_url="postgresql+psycopg://user:password@localhost/gv",
            cors_allowed_origins=["https://example.org"],
            supabase_url="https://example.supabase.co",
            auth_issuer="https://example.supabase.co/auth/v1",
            auth_jwks_url="https://example.supabase.co/auth/v1/.well-known/jwks.json",
        )


def test_qc_exception_returns_503_without_rows(
    owner_engine: Engine, tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """synthetic adapter verification, not physical-capture evidence."""
    users = seed_users(owner_engine)
    device_id = seed_device(owner_engine, users["admin"])
    sample_id = seed_sample(owner_engine, users["operator"])
    session_id = seed_session(
        owner_engine,
        sample_id,
        user_id=users["operator"],
        device_id=device_id,
        capture_source="pi5_conveyor_v2",
    )
    principal = Principal(
        user_id=users["operator"], role="operator", display_name="Synthetic operator"
    )
    qc = GrainvisionCoreCaptureQc()

    def broken(*args, **kwargs):
        raise RuntimeError("injected core fault")

    monkeypatch.setattr(qc._core.qc, "evaluate_capture_qc", broken)
    factory = CaptureUnitOfWorkFactory(owner_engine)
    service = PairIngestService(
        factory,
        AssetService(factory, LocalFsBlobStore(tmp_path / "blobs")),
        qc,
        max_upload_bytes=52_428_800,
        max_image_pixels=40_000_000,
    )
    rgb, nir = _sharp()
    with pytest.raises(PairIngestError) as error:
        service.ingest(
            principal,
            session_id,
            metadata=PairMetadataIn(frame_index=0, pairing_method="sequential_capture"),
            rgb_source=io.BytesIO(_image(rgb)),
            nir_source=io.BytesIO(_image(nir)),
        )
    assert error.value.status_code == 503
    assert error.value.code == "capture_qc_unavailable"
    with owner_engine.connect() as conn:
        assert conn.execute(select(ImagePair.__table__)).all() == []
        assert conn.execute(select(Asset.__table__)).all() == []


def test_genuine_engine_preserves_ownership_and_replay_route(pair_route_context) -> None:
    """synthetic adapter verification, not physical-capture evidence."""
    context = pair_route_context
    context["app"].state.capture_qc_port = GrainvisionCoreCaptureQc()
    client = context["client"]
    session_id = context["op_session"]
    rgb, nir = _sharp()
    files = {
        "rgb": ("rgb.png", _image(rgb), "image/png"),
        "nir": ("nir.png", _image(nir), "image/png"),
    }
    metadata = {"metadata": json.dumps({"frame_index": 0, "pairing_method": "sequential_capture"})}
    route = f"/v1/sessions/{session_id}/pairs"
    assert (
        client.post(
            route, headers={"Authorization": "Bearer other_operator"}, files=files, data=metadata
        ).status_code
        == 403
    )
    created = client.post(
        route, headers={"Authorization": "Bearer operator"}, files=files, data=metadata
    )
    assert created.status_code == 201, created.text
    assert created.json()["qc_status"] == "passed"
    replayed = client.post(
        route, headers={"Authorization": "Bearer operator"}, files=files, data=metadata
    )
    assert replayed.status_code == 200
    assert replayed.json()["image_pair_id"] == created.json()["image_pair_id"]
