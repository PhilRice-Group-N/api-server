"""Register a local ONNX model bundle from weights/model_manifest.json."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import tempfile
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, version
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID, uuid4

from sqlalchemy import Engine, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import Settings
from app.core_adapter.runtime import compute_artifact_identity_sha256, model_manifest
from app.db.engine import create_db_engine, parse_database_url
from app.db.utc import utc_now
from app.models.analysis import ModelArtifact
from app.models.capture import Asset
from app.models.identity import User
from app.services.artifact_registry import ArtifactError, ArtifactRegistry
from app.storage.local_fs import LocalFsBlobStore
from scripts.local_postgres import ProvisioningError, validate_local_target

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_ARM_ORDER = ("A_rgb", "B_nir", "C_dual_branch", "D_4ch_early_fusion")
_ARM_CHANNELS = {
    "A_rgb": 3,
    "B_nir": 3,
    "C_dual_branch": 3,
    "D_4ch_early_fusion": 4,
}
_CHUNK_SIZE = 65536


class ModelRegistrationError(ValueError):
    """Safe validation or registration failure for model bundle registration."""


@dataclass(frozen=True)
class _VerifiedFile:
    path: Path
    sha256: str
    byte_size: int


@dataclass(frozen=True)
class _ArmSpec:
    arm_code: str
    input_channels: int
    primary: _VerifiedFile
    secondary: _VerifiedFile | None


def _is_valid_sha256(value: object) -> bool:
    return isinstance(value, str) and bool(_HEX64.fullmatch(value))


def _hash_file(path: Path) -> tuple[str, int]:
    hasher = hashlib.sha256()
    total = 0
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(_CHUNK_SIZE), b""):
            hasher.update(chunk)
            total += len(chunk)
    return hasher.hexdigest(), total


def _resolve_bundle_file(manifest_path: Path, rel_path: object) -> Path:
    if not isinstance(rel_path, str) or not rel_path.strip():
        raise ModelRegistrationError("model file path must be a non-empty relative path")
    candidate_rel = Path(rel_path)
    if candidate_rel.is_absolute() or ".." in candidate_rel.parts:
        raise ModelRegistrationError("model file path must stay within the model bundle")

    manifest_dir = manifest_path.parent.resolve()
    roots = [manifest_dir]
    if candidate_rel.parts and candidate_rel.parts[0] == manifest_dir.name:
        roots.append(manifest_dir.parent.resolve())

    for root in roots:
        resolved = (root / candidate_rel).resolve()
        try:
            resolved.relative_to(root)
        except ValueError:
            continue
        if resolved.is_file():
            return resolved

    raise ModelRegistrationError(f"model file not found: {rel_path}")


def _verify_bundle_file(
    manifest_path: Path, rel_path: object, expected_sha256: object
) -> _VerifiedFile:
    if not _is_valid_sha256(expected_sha256):
        raise ModelRegistrationError("expected sha256 must be 64 lowercase hex characters")
    assert isinstance(expected_sha256, str)
    resolved = _resolve_bundle_file(manifest_path, rel_path)
    actual_sha256, byte_size = _hash_file(resolved)
    if byte_size <= 0:
        raise ModelRegistrationError("model file must not be empty")
    if actual_sha256 != expected_sha256:
        raise ModelRegistrationError("model file sha256 mismatch")
    return _VerifiedFile(path=resolved, sha256=actual_sha256, byte_size=byte_size)


def _parse_class_map(raw: dict[str, object]) -> dict[str, object]:
    mapping = raw.get("class_mapping")
    if mapping is not None:
        if not isinstance(mapping, dict) or not mapping:
            raise ModelRegistrationError("class_mapping must be a non-empty object")
        names: list[str] = []
        for idx in range(len(mapping)):
            name = mapping.get(str(idx))
            if not isinstance(name, str) or not name.strip():
                raise ModelRegistrationError(
                    "class_mapping must map contiguous string indices '0'..'N-1' to class names"
                )
            names.append(name)
        return {"class_names": names}

    names_list = raw.get("class_names")
    if (
        isinstance(names_list, list)
        and names_list
        and all(isinstance(item, str) and item.strip() for item in names_list)
    ):
        return {"class_names": list(names_list)}
    raise ModelRegistrationError("manifest must include class_mapping or class_names")


def _check_core_compatibility(declared: object) -> None:
    if declared is None:
        return
    if not isinstance(declared, str) or not declared.strip():
        raise ModelRegistrationError("compatible_grainvision_core_version must be a string")
    try:
        installed = version("grainvision-core")
    except PackageNotFoundError as exc:
        raise ModelRegistrationError("grainvision-core is not installed") from exc
    if declared != installed:
        raise ModelRegistrationError(
            "bundle is not compatible with the installed grainvision-core version"
        )


def _parse_manifest(
    manifest_path: Path,
) -> tuple[str, str, int, dict[str, object], _VerifiedFile, bytes, list[_ArmSpec]]:
    if not manifest_path.is_file():
        raise ModelRegistrationError("model_manifest.json not found")
    try:
        manifest_bytes = manifest_path.read_bytes()
    except OSError as exc:
        raise ModelRegistrationError("model_manifest.json could not be read") from exc
    manifest_size = len(manifest_bytes)
    if manifest_size <= 0:
        raise ModelRegistrationError("model_manifest.json must not be empty")
    manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
    try:
        raw = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ModelRegistrationError("model_manifest.json is not valid UTF-8 JSON") from exc
    if not isinstance(raw, dict):
        raise ModelRegistrationError("model_manifest.json must be a JSON object")

    _check_core_compatibility(raw.get("compatible_grainvision_core_version"))
    family = raw.get("model_family")
    version_tag = raw.get("model_version")
    input_size = raw.get("input_size")
    if not isinstance(family, str) or not family.strip():
        raise ModelRegistrationError("model_family is required")
    if not isinstance(version_tag, str) or not version_tag.strip():
        raise ModelRegistrationError("model_version is required")
    if isinstance(input_size, bool) or not isinstance(input_size, int) or input_size <= 0:
        raise ModelRegistrationError("input_size must be a positive integer")

    class_map_json = _parse_class_map(raw)
    arms_raw = raw.get("arms")
    if not isinstance(arms_raw, dict) or not arms_raw:
        raise ModelRegistrationError("arms must be a non-empty object")
    artifacts_raw = raw.get("artifacts")
    if artifacts_raw is not None and not isinstance(artifacts_raw, dict):
        raise ModelRegistrationError("artifacts must be an object when present")

    verified_by_arm: dict[str, _ArmSpec] = {}
    for arm_code, arm_entry in arms_raw.items():
        if arm_code not in _ARM_CHANNELS:
            raise ModelRegistrationError(f"unsupported model arm: {arm_code}")
        if not isinstance(arm_entry, dict):
            raise ModelRegistrationError(f"arm entry must be an object: {arm_code}")
        expected_channels = _ARM_CHANNELS[arm_code]
        if isinstance(artifacts_raw, dict) and arm_code in artifacts_raw:
            artifact_meta = artifacts_raw[arm_code]
            if isinstance(artifact_meta, dict):
                declared_ch = artifact_meta.get("input_channels")
                if declared_ch is not None and declared_ch != expected_channels:
                    raise ModelRegistrationError(f"input_channels mismatch for arm: {arm_code}")
                declared_sha = artifact_meta.get("onnx_sha256")
                if declared_sha is not None and declared_sha != arm_entry.get("primary_sha256"):
                    raise ModelRegistrationError(f"onnx_sha256 mismatch for arm: {arm_code}")

        primary = _verify_bundle_file(
            manifest_path, arm_entry.get("primary_onnx"), arm_entry.get("primary_sha256")
        )
        sec_path = arm_entry.get("secondary_onnx")
        sec_sha = arm_entry.get("secondary_sha256")
        if arm_code == "C_dual_branch":
            secondary = _verify_bundle_file(manifest_path, sec_path, sec_sha)
        else:
            if sec_path is not None or sec_sha is not None:
                raise ModelRegistrationError(
                    f"secondary artifact is only allowed for C_dual_branch: {arm_code}"
                )
            secondary = None
        verified_by_arm[arm_code] = _ArmSpec(
            arm_code=arm_code,
            input_channels=expected_channels,
            primary=primary,
            secondary=secondary,
        )

    if "C_dual_branch" in verified_by_arm:
        explicit_c = verified_by_arm["C_dual_branch"]
        arm_a = verified_by_arm.get("A_rgb")
        arm_b = verified_by_arm.get("B_nir")
        if arm_a is None or arm_b is None:
            raise ModelRegistrationError("C_dual_branch requires both A_rgb and B_nir arms")
        if (
            explicit_c.primary.sha256 != arm_a.primary.sha256
            or explicit_c.secondary is None
            or explicit_c.secondary.sha256 != arm_b.primary.sha256
        ):
            raise ModelRegistrationError("C_dual_branch must reuse the A_rgb and B_nir files")
    elif "A_rgb" in verified_by_arm and "B_nir" in verified_by_arm:
        verified_by_arm["C_dual_branch"] = _ArmSpec(
            arm_code="C_dual_branch",
            input_channels=_ARM_CHANNELS["C_dual_branch"],
            primary=verified_by_arm["A_rgb"].primary,
            secondary=verified_by_arm["B_nir"].primary,
        )

    ordered = [verified_by_arm[arm] for arm in _ARM_ORDER if arm in verified_by_arm]
    manifest_file = _VerifiedFile(
        path=manifest_path.resolve(), sha256=manifest_sha256, byte_size=manifest_size
    )
    return family, version_tag, input_size, class_map_json, manifest_file, manifest_bytes, ordered


def _copy_artifact_file(source: _VerifiedFile, artifact_root: Path) -> Path:
    artifact_root.mkdir(parents=True, exist_ok=True)
    if artifact_root.is_symlink():
        raise ModelRegistrationError("artifact root must not be a symlink")
    destination = artifact_root / source.sha256
    try:
        dest_stat = destination.lstat()
    except FileNotFoundError:
        dest_stat = None
    if dest_stat is not None:
        if not stat.S_ISREG(dest_stat.st_mode):
            raise ModelRegistrationError(
                "artifact destination exists and is not a regular non-symlink file"
            )
        existing_sha, _ = _hash_file(destination)
        if existing_sha != source.sha256:
            raise ModelRegistrationError("existing artifact file failed checksum verification")
        return destination

    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-artifact-", dir=artifact_root)
    tmp_path = Path(tmp_name)
    try:
        hasher = hashlib.sha256()
        with os.fdopen(fd, "wb") as target, source.path.open("rb") as src:
            fd = -1
            for chunk in iter(lambda: src.read(_CHUNK_SIZE), b""):
                target.write(chunk)
                hasher.update(chunk)
        if hasher.hexdigest() != source.sha256:
            raise ModelRegistrationError("copied artifact file failed checksum verification")
        os.replace(tmp_path, destination)
    except BaseException:
        if fd != -1:
            os.close(fd)
        tmp_path.unlink(missing_ok=True)
        raise
    return destination


def _ensure_asset_row(
    session: Session,
    *,
    sha256: str,
    byte_size: int,
    first_registered_role: str,
    media_type: str,
) -> None:
    existing = session.get(Asset, sha256)
    if existing is not None:
        if existing.purged_at is not None or existing.byte_size != byte_size:
            raise ModelRegistrationError("conflicting asset record already exists")
        return
    session.add(
        Asset(
            sha256=sha256,
            first_registered_role=first_registered_role,
            media_type=media_type,
            byte_size=byte_size,
            width_px=None,
            height_px=None,
            storage_backend="local_fs",
            created_at=utc_now(),
            purged_at=None,
        )
    )


def _conflicts(existing: ModelArtifact, expected: dict[str, object]) -> bool:
    return any(getattr(existing, key) != value for key, value in expected.items())


def register_bundle(
    engine: Engine,
    artifact_root: Path,
    manifest_path: Path,
    *,
    actor_user_id: UUID,
    blob_root: Path,
) -> dict[str, UUID]:
    """Verify a model bundle, stage files, and register all arms in one transaction."""
    family, version_tag, input_size, class_map_json, manifest_file, manifest_bytes, arms = (
        _parse_manifest(manifest_path)
    )

    with Session(engine) as session:
        if session.get(User, actor_user_id) is None:
            raise ModelRegistrationError("actor user not found")

    # Preflight every arm before any mutation so a late conflict leaves nothing behind.
    planned: list[tuple[_ArmSpec, str | None, str, UUID | None]] = []
    with Session(engine) as session:
        for arm in arms:
            secondary_sha = arm.secondary.sha256 if arm.secondary is not None else None
            candidate = SimpleNamespace(
                family=family,
                arm_code=arm.arm_code,
                version_tag=version_tag,
                sha256=arm.primary.sha256,
                secondary_sha256=secondary_sha,
                input_size=input_size,
                class_map_json=class_map_json,
            )
            identity_sha = compute_artifact_identity_sha256(
                model_manifest(
                    candidate,
                    artifact_root / arm.primary.sha256,
                    artifact_root / secondary_sha if secondary_sha else None,
                )
            )
            existing = session.execute(
                select(ModelArtifact).where(ModelArtifact.artifact_identity_sha256 == identity_sha)
            ).scalar_one_or_none()
            existing_id: UUID | None = None
            if existing is not None:
                if _conflicts(
                    existing,
                    {
                        "family": family,
                        "arm_code": arm.arm_code,
                        "version_tag": version_tag,
                        "runtime_format": "onnx",
                        "precision": "fp32",
                        "sha256": arm.primary.sha256,
                        "secondary_sha256": secondary_sha,
                        "artifact_manifest_sha256": manifest_file.sha256,
                        "input_channels": arm.input_channels,
                        "input_size": input_size,
                        "class_map_json": class_map_json,
                    },
                ):
                    raise ModelRegistrationError("conflicting model_artifacts row already exists")
                existing_id = existing.id
            planned.append((arm, secondary_sha, identity_sha, existing_id))

    unique_onnx: dict[str, _VerifiedFile] = {}
    for arm in arms:
        unique_onnx[arm.primary.sha256] = arm.primary
        if arm.secondary is not None:
            unique_onnx[arm.secondary.sha256] = arm.secondary

    for file_info in unique_onnx.values():
        _copy_artifact_file(file_info, artifact_root)
    # Content-addressed provenance copy of the manifest bytes that were hashed and parsed.
    blob_root.mkdir(parents=True, exist_ok=True)
    LocalFsBlobStore(blob_root).put(BytesIO(manifest_bytes), expected_sha256=manifest_file.sha256)

    registered_ids: dict[str, UUID] = {}
    try:
        with Session(engine) as session, session.begin():
            _ensure_asset_row(
                session,
                sha256=manifest_file.sha256,
                byte_size=manifest_file.byte_size,
                first_registered_role="model_manifest",
                media_type="application/json",
            )
            for digest, file_info in unique_onnx.items():
                _ensure_asset_row(
                    session,
                    sha256=digest,
                    byte_size=file_info.byte_size,
                    first_registered_role="model_artifact",
                    media_type="application/octet-stream",
                )
            session.flush()
            for arm, secondary_sha, identity_sha, existing_id in planned:
                if existing_id is not None:
                    registered_ids[arm.arm_code] = existing_id
                    continue
                row = ModelArtifact(
                    id=uuid4(),
                    registered_by_user_id=actor_user_id,
                    created_at=utc_now(),
                    family=family,
                    arm_code=arm.arm_code,
                    version_tag=version_tag,
                    runtime_format="onnx",
                    precision="fp32",
                    sha256=arm.primary.sha256,
                    secondary_sha256=secondary_sha,
                    artifact_manifest_sha256=manifest_file.sha256,
                    artifact_identity_sha256=identity_sha,
                    input_channels=arm.input_channels,
                    input_size=input_size,
                    class_map_json=class_map_json,
                )
                session.add(row)
                registered_ids[arm.arm_code] = row.id
    except IntegrityError as exc:
        raise ModelRegistrationError("conflicting model_artifacts row already exists") from exc

    registry = ArtifactRegistry(engine, artifact_root)
    for artifact_id in registered_ids.values():
        registry.resolve(artifact_id)
    return registered_ids


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="Path to the model bundle's weights/model_manifest.json file.",
    )
    parser.add_argument(
        "--actor-user-id",
        type=UUID,
        required=True,
        help="UUID of the registered user recorded in registered_by_user_id.",
    )
    args = parser.parse_args()
    engine = None
    try:
        settings = Settings()
        url = settings.database_url.get_secret_value()
        parsed = parse_database_url(url)
        if parsed.drivername == "sqlite":
            if parsed.query:
                raise ValueError("nonlocal database")
        else:
            validate_local_target(url)
        engine = create_db_engine(url)
        registered = register_bundle(
            engine,
            settings.artifact_root,
            args.manifest,
            actor_user_id=args.actor_user_id,
            blob_root=settings.blob_root,
        )
        for arm_code, artifact_id in registered.items():
            print(f"{arm_code}={artifact_id}")
    except ModelRegistrationError as exc:
        parser.exit(1, f"Model registration refused: {exc}\n")
    except (ArtifactError, ValueError, ProvisioningError, OSError):
        parser.exit(1, "Model registration refused. Check local settings, manifest, and files.\n")
    finally:
        if engine is not None:
            engine.dispose()


if __name__ == "__main__":
    main()
