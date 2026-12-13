"""Tests for local model bundle registration CLI (scripts/register_model.py)."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core_adapter.runtime import compute_artifact_identity_sha256, model_manifest
from app.models.analysis import ModelArtifact
from app.models.capture import Asset
from app.services.artifact_registry import ArtifactRegistry
from scripts import register_model
from tests.capture_support import seed_users

pytest_plugins = ("tests.capture_support",)


def _make_fake_bundle(
    root: Path,
    *,
    include_c: bool = True,
    corrupt_arm: str | None = None,
    manifest_overrides: dict[str, object] | None = None,
) -> tuple[Path, dict[str, str]]:
    weights_dir = root / "weights"
    weights_dir.mkdir(parents=True, exist_ok=True)
    files = {
        "A_rgb": ("yolo26_model_A_rgb.onnx", b"synthetic-onnx-arm-A"),
        "B_nir": ("yolo26_model_B_nir.onnx", b"synthetic-onnx-arm-B"),
        "D_4ch_early_fusion": ("yolo26_model_D_4ch.onnx", b"synthetic-onnx-arm-D"),
    }
    digests: dict[str, str] = {}
    for arm, (filename, payload) in files.items():
        path = weights_dir / filename
        path.write_bytes(payload)
        digests[arm] = hashlib.sha256(payload).hexdigest()

    if corrupt_arm is not None:
        filename, _ = files[corrupt_arm]
        (weights_dir / filename).write_bytes(b"corrupted-bytes")

    arms: dict[str, object] = {
        "D_4ch_early_fusion": {
            "primary_onnx": f"weights/{files['D_4ch_early_fusion'][0]}",
            "primary_sha256": digests["D_4ch_early_fusion"],
            "secondary_onnx": None,
            "secondary_sha256": None,
        },
        "A_rgb": {
            "primary_onnx": f"weights/{files['A_rgb'][0]}",
            "primary_sha256": digests["A_rgb"],
            "secondary_onnx": None,
            "secondary_sha256": None,
        },
        "B_nir": {
            "primary_onnx": f"weights/{files['B_nir'][0]}",
            "primary_sha256": digests["B_nir"],
            "secondary_onnx": None,
            "secondary_sha256": None,
        },
    }
    if include_c:
        arms["C_dual_branch"] = {
            "primary_onnx": f"weights/{files['A_rgb'][0]}",
            "primary_sha256": digests["A_rgb"],
            "secondary_onnx": f"weights/{files['B_nir'][0]}",
            "secondary_sha256": digests["B_nir"],
        }

    manifest: dict[str, object] = {
        "compatible_grainvision_core_version": "0.1.0",
        "model_family": "yolo26n-seg",
        "model_version": "0.2.0-demo",
        "input_size": 640,
        "class_mapping": {
            "0": "milled_grain",
            "1": "chalky_region",
            "2": "discolored",
            "3": "red",
            "4": "paddy_admixture",
            "5": "foreign_matter",
        },
        "arms": arms,
        "artifacts": {
            "A_rgb": {
                "onnx_file": f"weights/{files['A_rgb'][0]}",
                "onnx_sha256": digests["A_rgb"],
                "input_channels": 3,
            },
            "B_nir": {
                "onnx_file": f"weights/{files['B_nir'][0]}",
                "onnx_sha256": digests["B_nir"],
                "input_channels": 3,
            },
            "D_4ch_early_fusion": {
                "onnx_file": f"weights/{files['D_4ch_early_fusion'][0]}",
                "onnx_sha256": digests["D_4ch_early_fusion"],
                "input_channels": 4,
            },
        },
    }
    if manifest_overrides:
        manifest.update(manifest_overrides)

    manifest_path = weights_dir / "model_manifest.json"
    manifest_bytes = json.dumps(manifest, indent=2).encode("utf-8")
    manifest_path.write_bytes(manifest_bytes)
    digests["manifest"] = hashlib.sha256(manifest_bytes).hexdigest()
    return manifest_path, digests


def test_register_bundle_stages_files_and_creates_rows(owner_engine, tmp_path) -> None:
    users = seed_users(owner_engine)
    bundle_dir = tmp_path / "bundle"
    artifact_root = tmp_path / "artifacts"
    manifest_path, digests = _make_fake_bundle(bundle_dir)

    registered = register_model.register_bundle(
        owner_engine,
        artifact_root,
        manifest_path,
        actor_user_id=users["admin"],
        blob_root=tmp_path / "blobs",
    )
    assert list(registered.keys()) == [
        "A_rgb",
        "B_nir",
        "C_dual_branch",
        "D_4ch_early_fusion",
    ]
    assert len(set(registered.values())) == 4

    for arm in ("A_rgb", "B_nir", "D_4ch_early_fusion"):
        staged = artifact_root / digests[arm]
        assert staged.is_file()
        assert hashlib.sha256(staged.read_bytes()).hexdigest() == digests[arm]

    registry = ArtifactRegistry(owner_engine, artifact_root)
    expected_classes = (
        "milled_grain",
        "chalky_region",
        "discolored",
        "red",
        "paddy_admixture",
        "foreign_matter",
    )
    for artifact_id in registered.values():
        resolved = registry.resolve(artifact_id)
        assert resolved.class_names == expected_classes

    with Session(owner_engine) as session:
        for digest in (
            digests["A_rgb"],
            digests["B_nir"],
            digests["D_4ch_early_fusion"],
            digests["manifest"],
        ):
            asset = session.get(Asset, digest)
            assert asset is not None
            assert asset.storage_backend == "local_fs"

        for arm_code, artifact_id in registered.items():
            row = session.get(ModelArtifact, artifact_id)
            assert row is not None
            assert row.family == "yolo26n-seg"
            assert row.arm_code == arm_code
            assert row.version_tag == "0.2.0-demo"
            assert row.runtime_format == "onnx"
            assert row.precision == "fp32"
            assert row.artifact_manifest_sha256 == digests["manifest"]
            assert row.input_size == 640
            assert row.class_map_json == {"class_names": list(expected_classes)}
            assert row.registered_by_user_id == users["admin"]
            assert row.artifact_identity_sha256 == compute_artifact_identity_sha256(
                model_manifest(
                    row,
                    artifact_root / row.sha256,
                    artifact_root / row.secondary_sha256 if row.secondary_sha256 else None,
                )
            )

        dual = session.get(ModelArtifact, registered["C_dual_branch"])
        assert dual is not None
        assert dual.sha256 == digests["A_rgb"]
        assert dual.secondary_sha256 == digests["B_nir"]
        assert dual.input_channels == 3

        early = session.get(ModelArtifact, registered["D_4ch_early_fusion"])
        assert early is not None
        assert early.sha256 == digests["D_4ch_early_fusion"]
        assert early.secondary_sha256 is None
        assert early.input_channels == 4

    # Re-running the same bundle is idempotent and returns identical IDs.
    repeated = register_model.register_bundle(
        owner_engine,
        artifact_root,
        manifest_path,
        actor_user_id=users["admin"],
        blob_root=tmp_path / "blobs",
    )
    assert repeated == registered

    # A different file reusing the same (family, arm_code, version_tag) fails safely.
    alt_dir = tmp_path / "alt-bundle" / "weights"
    alt_dir.mkdir(parents=True)
    alt_onnx = alt_dir / "yolo26_model_A_rgb.onnx"
    alt_onnx.write_bytes(b"different-onnx-arm-A")
    alt_sha = hashlib.sha256(alt_onnx.read_bytes()).hexdigest()
    alt_manifest = alt_dir / "model_manifest.json"
    alt_manifest.write_text(
        json.dumps(
            {
                "model_family": "yolo26n-seg",
                "model_version": "0.2.0-demo",
                "input_size": 640,
                "class_mapping": {"0": "milled_grain", "1": "chalky_region"},
                "arms": {
                    "A_rgb": {
                        "primary_onnx": "weights/yolo26_model_A_rgb.onnx",
                        "primary_sha256": alt_sha,
                        "secondary_onnx": None,
                        "secondary_sha256": None,
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(register_model.ModelRegistrationError, match="conflicting"):
        register_model.register_bundle(
            owner_engine,
            artifact_root,
            alt_manifest,
            actor_user_id=users["admin"],
            blob_root=tmp_path / "blobs",
        )


def test_register_bundle_synthesizes_c_dual_branch_when_omitted(owner_engine, tmp_path) -> None:
    users = seed_users(owner_engine)
    manifest_path, digests = _make_fake_bundle(tmp_path / "bundle", include_c=False)
    artifact_root = tmp_path / "artifacts"

    registered = register_model.register_bundle(
        owner_engine,
        artifact_root,
        manifest_path,
        actor_user_id=users["admin"],
        blob_root=tmp_path / "blobs",
    )
    assert set(registered) == {"A_rgb", "B_nir", "C_dual_branch", "D_4ch_early_fusion"}
    with Session(owner_engine) as session:
        dual = session.get(ModelArtifact, registered["C_dual_branch"])
        assert dual is not None
        assert dual.sha256 == digests["A_rgb"]
        assert dual.secondary_sha256 == digests["B_nir"]


def test_register_bundle_rejects_checksum_mismatch_without_side_effects(
    owner_engine, tmp_path
) -> None:
    users = seed_users(owner_engine)
    manifest_path, _ = _make_fake_bundle(tmp_path / "bundle", corrupt_arm="B_nir")
    artifact_root = tmp_path / "artifacts"

    with pytest.raises(register_model.ModelRegistrationError, match="sha256 mismatch"):
        register_model.register_bundle(
            owner_engine,
            artifact_root,
            manifest_path,
            actor_user_id=users["admin"],
            blob_root=tmp_path / "blobs",
        )

    assert not artifact_root.exists()
    with Session(owner_engine) as session:
        assert session.execute(select(ModelArtifact)).scalars().all() == []
        assert session.execute(select(Asset)).scalars().all() == []


def test_register_bundle_rejects_path_traversal_and_missing_actor(owner_engine, tmp_path) -> None:
    users = seed_users(owner_engine)
    outside = tmp_path / "outside.onnx"
    outside.write_bytes(b"outside-bytes")
    outside_sha = hashlib.sha256(outside.read_bytes()).hexdigest()
    manifest_path, _ = _make_fake_bundle(
        tmp_path / "bundle",
        manifest_overrides={
            "arms": {
                "A_rgb": {
                    "primary_onnx": "../../outside.onnx",
                    "primary_sha256": outside_sha,
                    "secondary_onnx": None,
                    "secondary_sha256": None,
                }
            },
            "artifacts": {},
        },
    )
    with pytest.raises(register_model.ModelRegistrationError, match="bundle"):
        register_model.register_bundle(
            owner_engine,
            tmp_path / "artifacts",
            manifest_path,
            actor_user_id=users["admin"],
            blob_root=tmp_path / "blobs",
        )

    valid_manifest, _ = _make_fake_bundle(tmp_path / "valid-bundle")
    with pytest.raises(register_model.ModelRegistrationError, match="actor user"):
        register_model.register_bundle(
            owner_engine,
            tmp_path / "artifacts",
            valid_manifest,
            actor_user_id=uuid4(),
            blob_root=tmp_path / "blobs",
        )


def test_cli_prints_arm_ids_and_refuses_nonlocal_database(
    owner_engine, tmp_path, monkeypatch, capsys
) -> None:
    users = seed_users(owner_engine)
    manifest_path, _ = _make_fake_bundle(tmp_path / "bundle")
    artifact_root = tmp_path / "artifacts"

    # Non-local Postgres URL must be refused before connecting, without leaking credentials.
    remote_url = (
        "postgresql+psycopg://operator:synthetic-secret@db.example.invalid:5432/grainvision"
    )
    monkeypatch.setattr(
        register_model,
        "Settings",
        lambda: SimpleNamespace(
            database_url=SimpleNamespace(get_secret_value=lambda: remote_url),
            artifact_root=artifact_root,
            blob_root=tmp_path / "blobs",
        ),
    )

    def fail_engine(*_args, **_kwargs):
        raise AssertionError("database connection attempted")

    monkeypatch.setattr(register_model, "create_db_engine", fail_engine)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "register_model",
            "--manifest",
            str(manifest_path),
            "--actor-user-id",
            str(users["admin"]),
        ],
    )
    with pytest.raises(SystemExit, match="1"):
        register_model.main()
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "refused" in captured.err
    assert "synthetic-secret" not in captured.err
    assert "db.example.invalid" not in captured.err

    # Local target succeeds and prints each arm's model_artifact_id.
    monkeypatch.setattr(
        register_model,
        "Settings",
        lambda: SimpleNamespace(
            database_url=SimpleNamespace(get_secret_value=lambda: "sqlite:///local.db"),
            artifact_root=artifact_root,
            blob_root=tmp_path / "blobs",
        ),
    )
    # Keep fixture engine open when main() disposes it in finally.
    original_dispose = owner_engine.dispose
    monkeypatch.setattr(owner_engine, "dispose", lambda: None)
    monkeypatch.setattr(register_model, "create_db_engine", lambda _url: owner_engine)
    try:
        register_model.main()
    finally:
        monkeypatch.setattr(owner_engine, "dispose", original_dispose)

    lines = capsys.readouterr().out.strip().splitlines()
    parsed = dict(line.split("=", 1) for line in lines)
    assert list(parsed.keys()) == [
        "A_rgb",
        "B_nir",
        "C_dual_branch",
        "D_4ch_early_fusion",
    ]
    for value in parsed.values():
        UUID(value)


def _register(engine, tmp_path, manifest_path, users, artifact_root=None):
    return register_model.register_bundle(
        engine,
        artifact_root or tmp_path / "artifacts",
        manifest_path,
        actor_user_id=users["admin"],
        blob_root=tmp_path / "blobs",
    )


def _counts(engine) -> tuple[int, int]:
    with Session(engine) as session:
        return (
            len(session.execute(select(ModelArtifact)).scalars().all()),
            len(session.execute(select(Asset)).scalars().all()),
        )


def test_late_arm_conflict_leaves_no_rows(owner_engine, tmp_path) -> None:
    users = seed_users(owner_engine)
    manifest_path, digests = _make_fake_bundle(tmp_path / "bundle")
    # Pre-existing conflicting D row: same identity inputs, different class map.
    first_dir = tmp_path / "first"
    d_manifest, _ = _make_fake_bundle(first_dir)
    raw = json.loads(d_manifest.read_text(encoding="utf-8"))
    raw["arms"] = {"D_4ch_early_fusion": raw["arms"]["D_4ch_early_fusion"]}
    raw["artifacts"] = {}
    d_manifest.write_text(json.dumps(raw), encoding="utf-8")
    _register(owner_engine, tmp_path, d_manifest, users)
    before = _counts(owner_engine)

    with pytest.raises(register_model.ModelRegistrationError, match="conflicting"):
        _register(owner_engine, tmp_path, manifest_path, users)
    assert _counts(owner_engine) == before
    assert digests["A_rgb"]


def test_late_write_failure_rolls_back_all_rows(owner_engine, tmp_path, monkeypatch) -> None:
    users = seed_users(owner_engine)
    manifest_path, _ = _make_fake_bundle(tmp_path / "bundle")
    calls = {"n": 0}
    original = register_model.uuid4

    def flaky_uuid():
        calls["n"] += 1
        if calls["n"] == 4:
            raise RuntimeError("injected failure")
        return original()

    monkeypatch.setattr(register_model, "uuid4", flaky_uuid)
    with pytest.raises(RuntimeError, match="injected"):
        _register(owner_engine, tmp_path, manifest_path, users)
    assert _counts(owner_engine) == (0, 0)


def test_explicit_c_must_reuse_a_and_b_files(owner_engine, tmp_path) -> None:
    users = seed_users(owner_engine)
    manifest_path, digests = _make_fake_bundle(tmp_path / "bundle")
    raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    raw["arms"]["C_dual_branch"]["primary_onnx"] = raw["arms"]["D_4ch_early_fusion"]["primary_onnx"]
    raw["arms"]["C_dual_branch"]["primary_sha256"] = digests["D_4ch_early_fusion"]
    manifest_path.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(register_model.ModelRegistrationError, match="reuse"):
        _register(owner_engine, tmp_path, manifest_path, users)
    assert _counts(owner_engine) == (0, 0)


def test_incompatible_core_version_is_rejected(owner_engine, tmp_path) -> None:
    users = seed_users(owner_engine)
    manifest_path, _ = _make_fake_bundle(
        tmp_path / "bundle", manifest_overrides={"compatible_grainvision_core_version": "999.0.0"}
    )
    with pytest.raises(register_model.ModelRegistrationError, match="compatible"):
        _register(owner_engine, tmp_path, manifest_path, users)
    assert _counts(owner_engine) == (0, 0)


def test_existing_artifact_symlink_is_rejected(owner_engine, tmp_path) -> None:
    users = seed_users(owner_engine)
    manifest_path, digests = _make_fake_bundle(tmp_path / "bundle")
    artifact_root = tmp_path / "artifacts"
    artifact_root.mkdir()
    outside = tmp_path / "outside.onnx"
    outside.write_bytes(b"synthetic-onnx-arm-A")
    try:
        (artifact_root / digests["A_rgb"]).symlink_to(outside)
    except OSError:
        pytest.skip("symlinks unavailable")
    with pytest.raises(register_model.ModelRegistrationError, match="symlink"):
        _register(owner_engine, tmp_path, manifest_path, users, artifact_root)
    assert _counts(owner_engine) == (0, 0)


def test_manifest_bytes_are_retrievable_after_source_removal(owner_engine, tmp_path) -> None:
    users = seed_users(owner_engine)
    manifest_path, digests = _make_fake_bundle(tmp_path / "bundle")
    _register(owner_engine, tmp_path, manifest_path, users)
    manifest_path.unlink()
    with register_model.LocalFsBlobStore(tmp_path / "blobs").open_verified(
        digests["manifest"]
    ) as stream:
        assert hashlib.sha256(stream.read()).hexdigest() == digests["manifest"]
