"""Artifact integrity and typed failure tests on both database engines."""

import hashlib
import sqlite3
from types import SimpleNamespace
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.core_adapter.runtime import compute_artifact_identity_sha256, model_manifest
from app.models.analysis import ModelArtifact
from app.services.artifact_registry import (
    ArtifactChecksumMismatch,
    ArtifactIdentityMismatch,
    ArtifactMissing,
    ArtifactRegistry,
    ArtifactRetired,
    ArtifactUnsupported,
)
from tests.capture_support import NOW, seed_asset

pytest_plugins = ("tests.test_job_queue",)


def test_registry_integrity_matrix(queue_env, tmp_path):
    engine, _, principal, _, artifact_id = queue_env
    registry = ArtifactRegistry(engine, tmp_path)
    with pytest.raises(ArtifactMissing):
        registry.resolve(artifact_id)
    (tmp_path / ("a" * 64)).write_bytes(b"bad")
    with pytest.raises(ArtifactChecksumMismatch):
        registry.resolve(artifact_id)

    content = b"test only onnx bytes"
    digest = hashlib.sha256(content).hexdigest()
    seed_asset(engine, digest)
    (tmp_path / digest).write_bytes(content)

    def insert_artifact(version, **changes):
        candidate = dict(
            id=uuid4(),
            family="yolo11n-seg",
            arm_code="A_rgb",
            version_tag=version,
            runtime_format="onnx",
            precision="fp32",
            sha256=digest,
            secondary_sha256=None,
            artifact_manifest_sha256=digest,
            input_channels=3,
            input_size=640,
            class_map_json={},
            registered_by_user_id=principal.user_id,
            created_at=NOW,
        )
        candidate.update(changes)
        manifest = model_manifest(SimpleNamespace(**candidate), tmp_path / digest)
        candidate["artifact_identity_sha256"] = changes.get(
            "artifact_identity_sha256", compute_artifact_identity_sha256(manifest)
        )
        with engine.begin() as conn:
            conn.execute(ModelArtifact.__table__.insert().values(**candidate))
        return candidate["id"]

    valid = insert_artifact("valid")
    assert registry.resolve(valid).primary_sha256 == digest
    for version, changes, error in [
        ("identity", {"artifact_identity_sha256": "f" * 64}, ArtifactIdentityMismatch),
        ("retired", {"retired_at": NOW}, ArtifactRetired),
        ("format", {"runtime_format": "ncnn"}, ArtifactUnsupported),
        ("channel", {"input_channels": 4}, ArtifactUnsupported),
    ]:
        case_id = insert_artifact(version, **changes)
        with pytest.raises(error):
            registry.resolve(case_id)


def test_core_predictor_rejects_missing_and_checksum_before_loading_model(tmp_path):
    from app.core_adapter.runtime import ModelArmManifest, OnnxArmPredictor

    path = tmp_path / "test-only.onnx"
    manifest = ModelArmManifest("yolo11n-seg", "A_rgb", "v1", path, "a" * 64)
    with pytest.raises(FileNotFoundError):
        OnnxArmPredictor(manifest)
    path.write_bytes(b"test-only-invalid-onnx")
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        OnnxArmPredictor(manifest)


def test_register_computes_identity_and_resolves(queue_env, tmp_path):
    engine, _, principal, _, _ = queue_env
    content = b"test-only-registered-onnx"
    digest = hashlib.sha256(content).hexdigest()
    seed_asset(engine, digest)
    (tmp_path / digest).write_bytes(content)
    registry = ArtifactRegistry(engine, tmp_path)
    artifact_id = registry.register(
        registered_by_user_id=principal.user_id,
        family="yolo11n-seg",
        arm_code="A_rgb",
        version_tag="registered",
        runtime_format="onnx",
        precision="fp32",
        sha256=digest,
        secondary_sha256=None,
        artifact_manifest_sha256=digest,
        input_channels=3,
        input_size=640,
        class_map_json={},
    )
    manifest = registry.resolve(artifact_id)
    with engine.connect() as conn:
        identity = conn.execute(
            select(ModelArtifact.artifact_identity_sha256).where(ModelArtifact.id == artifact_id)
        ).scalar_one()
    assert identity == compute_artifact_identity_sha256(manifest)


def test_resolve_hashes_after_sqlite_session_closes(queue_env, tmp_path, monkeypatch):
    engine, _, _, _, artifact_id = queue_env
    registry = ArtifactRegistry(engine, tmp_path)
    if engine.dialect.name != "sqlite":
        with pytest.raises(ArtifactMissing):
            registry.resolve(artifact_id)
        return
    original = registry._verify_file

    def verify(digest):
        with sqlite3.connect(engine.url.database, timeout=0) as second:
            second.execute("BEGIN IMMEDIATE")
        return original(digest)

    monkeypatch.setattr(registry, "_verify_file", verify)
    with pytest.raises(ArtifactMissing):
        registry.resolve(artifact_id)
