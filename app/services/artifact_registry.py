"""Local immutable ONNX artifact registry and integrity checks."""

from __future__ import annotations

import hashlib
from pathlib import Path
from uuid import UUID, uuid4

from sqlalchemy import Engine
from sqlalchemy.orm import Session

from app.core_adapter.runtime import compute_artifact_identity_sha256, model_manifest
from app.db.utc import utc_now
from app.models.analysis import ModelArtifact


class ArtifactError(ValueError):
    code = "artifact_unsupported"


class ArtifactMissing(ArtifactError):
    code = "artifact_missing"


class ArtifactChecksumMismatch(ArtifactError):
    code = "artifact_checksum_mismatch"


class ArtifactIdentityMismatch(ArtifactError):
    code = "artifact_identity_mismatch"


class ArtifactUnsupported(ArtifactError):
    code = "artifact_unsupported"


class ArtifactRetired(ArtifactError):
    code = "artifact_retired"


_SUPPORTED_CHANNELS = {"A_rgb": 3, "B_nir": 3, "C_dual_branch": 3, "D_4ch_early_fusion": 4}


class ArtifactRegistry:
    def __init__(self, engine: Engine, root: Path) -> None:
        self.engine = engine
        self.root = Path(root)

    def _path(self, digest: str) -> Path:
        if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
            raise ArtifactUnsupported("invalid artifact digest")
        return self.root / digest

    def _verify_file(self, digest: str) -> Path:
        path = self._path(digest)
        if not path.is_file():
            raise ArtifactMissing("artifact file missing")
        hasher = hashlib.sha256()
        with path.open("rb") as source:
            for chunk in iter(lambda: source.read(65536), b""):
                hasher.update(chunk)
        actual = hasher.hexdigest()
        if actual != digest:
            raise ArtifactChecksumMismatch("artifact checksum mismatch")
        return path

    def _manifest(self, row: ModelArtifact):
        if row.retired_at is not None:
            raise ArtifactRetired("artifact retired")
        if (
            row.runtime_format != "onnx"
            or row.precision != "fp32"
            or row.arm_code not in _SUPPORTED_CHANNELS
            or row.input_channels != _SUPPORTED_CHANNELS[row.arm_code]
            or (row.arm_code == "C_dual_branch") != (row.secondary_sha256 is not None)
        ):
            raise ArtifactUnsupported("unsupported artifact format, arm, precision, or channels")
        primary = self._verify_file(row.sha256)
        secondary = self._verify_file(row.secondary_sha256) if row.secondary_sha256 else None
        manifest = model_manifest(row, primary, secondary)
        if compute_artifact_identity_sha256(manifest) != row.artifact_identity_sha256:
            raise ArtifactIdentityMismatch("artifact identity mismatch")
        return manifest

    def resolve(self, artifact_id: UUID):
        with Session(self.engine) as session:
            row = session.get(ModelArtifact, artifact_id)
            if row is None:
                raise ArtifactMissing("artifact registration missing")
            manifest = self._manifest(row)
            return manifest

    def register(self, *, registered_by_user_id: UUID, **fields) -> UUID:
        row = ModelArtifact(
            id=uuid4(), registered_by_user_id=registered_by_user_id, created_at=utc_now(), **fields
        )
        if row.artifact_identity_sha256 is None:
            row.artifact_identity_sha256 = compute_artifact_identity_sha256(
                model_manifest(
                    row,
                    self._verify_file(row.sha256),
                    self._verify_file(row.secondary_sha256) if row.secondary_sha256 else None,
                )
            )
        self._manifest(row)
        artifact_id = row.id
        with Session(self.engine) as session, session.begin():
            session.add(row)
        return artifact_id
