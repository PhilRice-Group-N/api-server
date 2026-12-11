"""Dual-engine service tests for AssetService and AssetContent."""

from __future__ import annotations

import errno
import hashlib
import io
import logging
import os
import shutil
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from threading import Barrier

import pytest
from sqlalchemy import Engine, func, select

from app.db.capture import CaptureUnitOfWorkFactory
from app.domain.capture_contract import (
    AssetRecord,
    CaptureUnitOfWorkPort,
    UniquenessConflict,
)
from app.domain.identity_contract import StorageUnavailable
from app.models.capture import Asset
from app.services.assets import SOURCE_MANIFEST_MEDIA_TYPE, AssetError, AssetService
from app.storage.local_fs import LocalFsBlobStore
from app.storage.supabase import SupabaseBlobStore
from tests.fakes.storage import FakeStorageTransport

pytest_plugins = ("tests.capture_support",)

NOW = datetime(2026, 12, 6, 12, 0, 0, tzinfo=UTC)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _count_assets(engine: Engine) -> int:
    with engine.connect() as conn:
        return int(conn.execute(select(func.count()).select_from(Asset.__table__)).scalar_one())


def _assert_asset_error(code: str, status: int, fn: object) -> AssetError:
    assert callable(fn)
    with pytest.raises(AssetError) as caught:
        fn()
    assert caught.value.code == code
    assert caught.value.status_code == status
    return caught.value


def test_register_and_open_image_round_trip_and_re_registration_metadata_rules(
    owner_engine: Engine,
    tmp_path: Path,
) -> None:
    blob_root = tmp_path / "blobs"
    blob_root.mkdir()
    store = LocalFsBlobStore(blob_root)
    factory = CaptureUnitOfWorkFactory(owner_engine)
    service = AssetService(factory, store)

    payload = b"\x89PNG\r\n\x1a\nsynthetic-rice-kernel-image-bytes" * 512
    digest = _sha256(payload)

    record, created = service.register(
        io.BytesIO(payload),
        media_type="image/png",
        first_registered_role="rgb",
        width_px=640,
        height_px=480,
        expected_sha256=digest,
    )
    assert created is True
    assert record.sha256 == digest
    assert record.byte_size == len(payload)
    assert record.media_type == "image/png"
    assert record.first_registered_role == "rgb"
    assert record.width_px == 640
    assert record.height_px == 480
    assert record.storage_backend == "local_fs"
    assert record.purged_at is None
    assert _count_assets(owner_engine) == 1

    # Informational metadata (first_registered_role, created_at) is preserved on replay (D10).
    replayed, created_again = service.register(
        io.BytesIO(payload),
        media_type="image/png",
        first_registered_role="nir",
        width_px=640,
        height_px=480,
    )
    assert created_again is False
    assert replayed == record
    assert replayed.first_registered_role == "rgb"
    assert _count_assets(owner_engine) == 1

    # Integrity metadata mismatch -> 409 immutable_record with details={} (D10).
    for bad_kwargs in (
        {"media_type": "image/jpeg", "width_px": 640, "height_px": 480},
        {"media_type": "image/png", "width_px": 1280, "height_px": 480},
        {"media_type": "image/png", "width_px": 640, "height_px": 960},
        {"media_type": "image/png", "width_px": None, "height_px": 480},
    ):
        err = _assert_asset_error(
            "immutable_record",
            409,
            lambda kw=bad_kwargs: service.register(
                io.BytesIO(payload),
                first_registered_role="rgb",
                **kw,
            ),
        )
        assert err.details == {}

    # Different storage_backend -> 409 immutable_record with details={}.
    central_service = AssetService(factory, SupabaseBlobStore(FakeStorageTransport()))
    backend_err = _assert_asset_error(
        "immutable_record",
        409,
        lambda: central_service.register(
            io.BytesIO(payload),
            media_type="image/png",
            first_registered_role="rgb",
            width_px=640,
            height_px=480,
        ),
    )
    assert backend_err.details == {}

    # Row remained unchanged after all 409 attempts.
    with factory.read() as scope:
        assert scope.assets.get(digest) == record

    content = service.open_image(digest)
    streamed = b"".join(content.iter_chunks())
    assert streamed == payload
    assert content.stream.closed is True


def test_register_validation_and_hash_mismatch_write_nothing(
    owner_engine: Engine,
    tmp_path: Path,
) -> None:
    blob_root = tmp_path / "blobs"
    blob_root.mkdir()
    store = LocalFsBlobStore(blob_root)
    service = AssetService(CaptureUnitOfWorkFactory(owner_engine), store)

    _assert_asset_error(
        "validation_error",
        422,
        lambda: service.register(
            io.BytesIO(b""),
            media_type="image/png",
            first_registered_role="rgb",
        ),
    )
    _assert_asset_error(
        "validation_error",
        422,
        lambda: service.register(
            io.BytesIO(b"abc"),
            media_type="image/png",
            first_registered_role="rgb",
            expected_sha256="not-hex",
        ),
    )
    _assert_asset_error(
        "validation_error",
        422,
        lambda: service.register(
            io.BytesIO(b"abc"),
            media_type="image/png",
            first_registered_role="rgb",
            width_px=0,
        ),
    )
    _assert_asset_error(
        "asset_hash_mismatch",
        422,
        lambda: service.register(
            io.BytesIO(b"authentic-bytes"),
            media_type="image/png",
            first_registered_role="rgb",
            expected_sha256="f" * 64,
        ),
    )

    assert _count_assets(owner_engine) == 0
    assert not (blob_root / "sha256").exists()
    assert not (blob_root / "staging").exists()


def test_concurrent_four_thread_register_converges_on_both_engines(
    owner_engine: Engine,
    tmp_path: Path,
) -> None:
    blob_root = tmp_path / "blobs"
    blob_root.mkdir()
    store = LocalFsBlobStore(blob_root)
    service = AssetService(CaptureUnitOfWorkFactory(owner_engine), store)

    payload = b"concurrent-service-registration-frame-" * 2048
    digest = _sha256(payload)
    barrier = Barrier(4)

    def _worker() -> tuple[AssetRecord, bool]:
        barrier.wait(timeout=10.0)
        return service.register(
            io.BytesIO(payload),
            media_type="image/png",
            first_registered_role="rgb",
            width_px=320,
            height_px=240,
            expected_sha256=digest,
        )

    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(_worker) for _ in range(4)]
        outcomes = [future.result(timeout=20.0) for future in futures]

    records = [rec for rec, _ in outcomes]
    created_flags = [flag for _, flag in outcomes]
    assert sum(1 for flag in created_flags if flag) == 1
    assert all(rec == records[0] for rec in records)
    assert _count_assets(owner_engine) == 1


def test_uniqueness_conflict_reread_applies_integrity_metadata_check(
    owner_engine: Engine,
    tmp_path: Path,
) -> None:
    blob_root = tmp_path / "blobs"
    blob_root.mkdir()
    store = LocalFsBlobStore(blob_root)
    real_factory = CaptureUnitOfWorkFactory(owner_engine)

    payload = b"uniqueness-conflict-race-check"
    digest = _sha256(payload)

    class _RacingWriteFactory:
        def __init__(self, mismatch: bool) -> None:
            self._mismatch = mismatch

        def read(self):
            return real_factory.read()

        @contextmanager
        def write(self) -> Iterator[CaptureUnitOfWorkPort]:
            # Simulate a concurrent writer committing right before our insert runs.
            with real_factory.write() as other:
                if other.assets.get(digest) is None:
                    other.assets.add(
                        AssetRecord(
                            sha256=digest,
                            first_registered_role="rgb",
                            media_type="image/tiff" if self._mismatch else "image/png",
                            byte_size=len(payload),
                            width_px=100,
                            height_px=100,
                            storage_backend="local_fs",
                            created_at=NOW,
                            purged_at=None,
                        )
                    )
                    other.commit()

            class _ConflictScope:
                class _ConflictAssets:
                    def get(self, _sha: str) -> AssetRecord | None:
                        return None

                    def add(self, _rec: AssetRecord) -> None:
                        raise UniquenessConflict("sha256")

                assets = _ConflictAssets()

                def commit(self) -> None:
                    pass

                def rollback(self) -> None:
                    pass

            yield _ConflictScope()  # type: ignore[misc]

    # When integrity metadata mismatches on the winning concurrent row -> 409 immutable_record.
    mismatch_service = AssetService(_RacingWriteFactory(mismatch=True), store)  # type: ignore[arg-type]
    err = _assert_asset_error(
        "immutable_record",
        409,
        lambda: mismatch_service.register(
            io.BytesIO(payload),
            media_type="image/png",
            first_registered_role="nir",
            width_px=100,
            height_px=100,
        ),
    )
    assert err.details == {}


def test_interrupted_blob_write_creates_no_row_and_stray_staging_not_visible(
    owner_engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    blob_root = tmp_path / "blobs"
    blob_root.mkdir()
    store = LocalFsBlobStore(blob_root)
    service = AssetService(CaptureUnitOfWorkFactory(owner_engine), store)
    payload = b"interrupted-service-register"
    digest = _sha256(payload)

    def _failing_link(src: os.PathLike[str], dst: os.PathLike[str]) -> None:
        raise OSError(errno.EIO, "disk link error")

    monkeypatch.setattr(os, "link", _failing_link)

    _assert_asset_error(
        "blob_store_unavailable",
        503,
        lambda: service.register(
            io.BytesIO(payload),
            media_type="image/png",
            first_registered_role="rgb",
        ),
    )
    assert _count_assets(owner_engine) == 0
    assert not (blob_root / "sha256" / digest[0:2] / digest[2:4] / digest).exists()
    assert list((blob_root / "staging").iterdir()) == []

    # Plant stray .tmp in staging: never visible through open_image.
    (blob_root / "staging" / f"{digest}.tmp").write_bytes(payload)
    _assert_asset_error("not_found", 404, lambda: service.open_image(digest))


def test_post_link_dir_fsync_failure_writes_no_row_and_retry_registers_once(
    owner_engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    blob_root = tmp_path / "blobs"
    blob_root.mkdir()
    store = LocalFsBlobStore(blob_root)
    service = AssetService(CaptureUnitOfWorkFactory(owner_engine), store)
    payload = b"service-post-link-dir-fsync-failure-bytes"
    digest = _sha256(payload)

    real_link = os.link
    real_fsync = os.fsync
    fail_post_link_fsync = False

    def _link_then_arm(src: os.PathLike[str], dst: os.PathLike[str]) -> None:
        nonlocal fail_post_link_fsync
        real_link(src, dst)
        fail_post_link_fsync = True

    def _fsync_failing_after_link(fd: int) -> None:
        nonlocal fail_post_link_fsync
        if fail_post_link_fsync:
            fail_post_link_fsync = False
            raise OSError(errno.EIO, "simulated post-link final-directory fsync failure")
        real_fsync(fd)

    monkeypatch.setattr(os, "link", _link_then_arm)
    monkeypatch.setattr(os, "fsync", _fsync_failing_after_link)

    _assert_asset_error(
        "blob_store_unavailable",
        503,
        lambda: service.register(
            io.BytesIO(payload),
            media_type="image/png",
            first_registered_role="rgb",
            width_px=32,
            height_px=32,
            expected_sha256=digest,
        ),
    )
    assert _count_assets(owner_engine) == 0

    monkeypatch.setattr(os, "link", real_link)
    monkeypatch.setattr(os, "fsync", real_fsync)

    _assert_asset_error(
        "blob_store_unavailable",
        503,
        lambda: service.register(
            io.BytesIO(payload),
            media_type="image/png",
            first_registered_role="rgb",
            width_px=32,
            height_px=32,
            expected_sha256=digest,
        ),
    )
    assert _count_assets(owner_engine) == 0

    recovered_service = AssetService(
        CaptureUnitOfWorkFactory(owner_engine),
        LocalFsBlobStore(blob_root),
    )
    record, created = recovered_service.register(
        io.BytesIO(payload),
        media_type="image/png",
        first_registered_role="rgb",
        width_px=32,
        height_px=32,
        expected_sha256=digest,
    )
    assert created is True
    assert record.sha256 == digest
    assert _count_assets(owner_engine) == 1


def test_corrupt_and_missing_blob_under_row_and_recovery_on_register(
    owner_engine: Engine,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    blob_root = tmp_path / "blobs"
    blob_root.mkdir()
    store = LocalFsBlobStore(blob_root)
    service = AssetService(CaptureUnitOfWorkFactory(owner_engine), store)

    payload = b"recoverable-missing-blob-bytes"
    digest = _sha256(payload)
    record, created = service.register(
        io.BytesIO(payload),
        media_type="image/png",
        first_registered_role="rgb",
        width_px=64,
        height_px=64,
    )
    assert created is True

    obj_path = blob_root / "sha256" / digest[0:2] / digest[2:4] / digest

    # 1. Corrupt object on disk -> open_image 500, register 500, file untouched.
    os.chmod(obj_path, 0o644)
    obj_path.write_bytes(b"corrupted-on-disk")
    os.chmod(obj_path, 0o444)

    with caplog.at_level(logging.WARNING):
        read_err = _assert_asset_error("internal_error", 500, lambda: service.open_image(digest))
    assert digest not in read_err.message
    assert str(tmp_path) not in read_err.message
    assert any(
        digest in rec.getMessage() and str(tmp_path) not in rec.getMessage()
        for rec in caplog.records
    )

    _assert_asset_error(
        "internal_error",
        500,
        lambda: service.register(
            io.BytesIO(payload),
            media_type="image/png",
            first_registered_role="rgb",
            width_px=64,
            height_px=64,
        ),
    )
    assert obj_path.read_bytes() == b"corrupted-on-disk"

    # 2. Missing blob under existing row -> open_image 500; register re-creates it -> open_image OK.
    os.unlink(obj_path)
    _assert_asset_error("internal_error", 500, lambda: service.open_image(digest))

    recovered, created_on_recover = service.register(
        io.BytesIO(payload),
        media_type="image/png",
        first_registered_role="rgb",
        width_px=64,
        height_px=64,
    )
    assert created_on_recover is False
    assert recovered == record
    assert obj_path.is_file()

    with service.open_image(digest) as content:
        assert b"".join(content.iter_chunks()) == payload


@pytest.mark.parametrize("fail_stage", ["add", "commit", "ambiguous_commit"])
def test_db_failure_after_blob_put_rolls_back_and_retry_is_idempotent(
    fail_stage: str,
    owner_engine: Engine,
    tmp_path: Path,
) -> None:
    blob_root = tmp_path / "blobs"
    blob_root.mkdir()
    store = LocalFsBlobStore(blob_root)
    real_factory = CaptureUnitOfWorkFactory(owner_engine)

    payload = f"db-failure-{fail_stage}-payload".encode()
    digest = _sha256(payload)
    fault_armed = True

    class _FaultyFactory:
        def read(self):
            return real_factory.read()

        @contextmanager
        def write(self) -> Iterator[CaptureUnitOfWorkPort]:
            nonlocal fault_armed
            with real_factory.write() as real_scope:
                if not fault_armed:
                    yield real_scope
                    return

                fault_armed = False

                class _ProxyAssets:
                    def get(self, sha: str) -> AssetRecord | None:
                        return real_scope.assets.get(sha)

                    def add(self, rec: AssetRecord) -> None:
                        if fail_stage == "add":
                            raise StorageUnavailable
                        real_scope.assets.add(rec)

                class _ProxyScope:
                    assets = _ProxyAssets()

                    def commit(self) -> None:
                        if fail_stage == "commit":
                            raise StorageUnavailable
                        real_scope.commit()
                        if fail_stage == "ambiguous_commit":
                            raise StorageUnavailable

                    def rollback(self) -> None:
                        real_scope.rollback()

                yield _ProxyScope()  # type: ignore[misc]

    service = AssetService(_FaultyFactory(), store)  # type: ignore[arg-type]

    _assert_asset_error(
        "database_unavailable",
        503,
        lambda: service.register(
            io.BytesIO(payload),
            media_type="image/png",
            first_registered_role="rgb",
            width_px=16,
            height_px=16,
        ),
    )

    obj_path = blob_root / "sha256" / digest[0:2] / digest[2:4] / digest
    assert obj_path.is_file()
    if fail_stage in {"add", "commit"}:
        assert _count_assets(owner_engine) == 0
    else:
        assert _count_assets(owner_engine) == 1

    # Retry succeeds idempotently with exactly one row.
    record, created = service.register(
        io.BytesIO(payload),
        media_type="image/png",
        first_registered_role="rgb",
        width_px=16,
        height_px=16,
    )
    assert record.sha256 == digest
    assert created is (fail_stage in {"add", "commit"})
    assert _count_assets(owner_engine) == 1


def test_purged_and_non_image_and_resource_boundary_rules(
    owner_engine: Engine,
    tmp_path: Path,
) -> None:
    blob_root = tmp_path / "blobs"
    blob_root.mkdir()
    store = LocalFsBlobStore(blob_root)
    service = AssetService(CaptureUnitOfWorkFactory(owner_engine), store)

    # 1. Purged row: register -> 409 immutable_record with NO blob write; open_image -> 404.
    purged_bytes = b"purged-asset-bytes"
    purged_digest = _sha256(purged_bytes)
    with owner_engine.begin() as conn:
        conn.execute(
            Asset.__table__.insert().values(
                sha256=purged_digest,
                first_registered_role="rgb",
                media_type="image/png",
                byte_size=len(purged_bytes),
                width_px=10,
                height_px=10,
                storage_backend="local_fs",
                created_at=NOW,
                purged_at=NOW,
            )
        )

    _assert_asset_error(
        "immutable_record",
        409,
        lambda: service.register(
            io.BytesIO(purged_bytes),
            media_type="image/png",
            first_registered_role="rgb",
            width_px=10,
            height_px=10,
        ),
    )
    purged_path = blob_root / "sha256" / purged_digest[0:2] / purged_digest[2:4] / purged_digest
    assert not purged_path.exists()
    _assert_asset_error("not_found", 404, lambda: service.open_image(purged_digest))

    # 2. Non-image assets (manifests, exports, weights, sync payloads) -> 404 on open_image.
    for role, media in (
        ("source_manifest", "application/json"),
        ("export", "text/csv"),
        ("weights", "application/octet-stream"),
        ("sync_payload", "application/gzip"),
    ):
        raw = f"non-image-{role}".encode()
        rec, _ = service.register(
            io.BytesIO(raw),
            media_type=media,
            first_registered_role=role,
        )
        _assert_asset_error("not_found", 404, lambda h=rec.sha256: service.open_image(h))

    # 3. Invalid hashes and unknown hashes -> 404.
    for bad in ("", "A" * 64, "../etc/passwd", "0" * 64):
        _assert_asset_error("not_found", 404, lambda h=bad: service.open_image(h))

    # 4. Storage backend mismatch -> 500 internal_error.
    remote_bytes = b"remote-stored-image"
    remote_digest = _sha256(remote_bytes)
    with owner_engine.begin() as conn:
        conn.execute(
            Asset.__table__.insert().values(
                sha256=remote_digest,
                first_registered_role="rgb",
                media_type="image/png",
                byte_size=len(remote_bytes),
                width_px=10,
                height_px=10,
                storage_backend="supabase_storage",
                created_at=NOW,
                purged_at=None,
            )
        )
    _assert_asset_error("internal_error", 500, lambda: service.open_image(remote_digest))

    # 5. Store root removed -> 503 blob_store_unavailable.
    img_bytes = b"valid-image-before-root-removal"
    img_rec, _ = service.register(
        io.BytesIO(img_bytes),
        media_type="image/png",
        first_registered_role="rgb",
        width_px=8,
        height_px=8,
    )
    shutil.rmtree(blob_root)
    _assert_asset_error(
        "blob_store_unavailable",
        503,
        lambda: service.open_image(img_rec.sha256),
    )


@pytest.mark.parametrize("payload_size", [1024, 200 * 1024])
def test_iter_chunks_detects_post_open_tampering_before_final_chunk(
    payload_size: int,
    owner_engine: Engine,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    blob_root = tmp_path / "blobs"
    blob_root.mkdir()
    store = LocalFsBlobStore(blob_root)
    service = AssetService(CaptureUnitOfWorkFactory(owner_engine), store)

    payload = b"A" * payload_size
    record, _ = service.register(
        io.BytesIO(payload),
        media_type="image/png",
        first_registered_role="rgb",
        width_px=32,
        height_px=32,
    )

    content = service.open_image(record.sha256)
    obj_path = blob_root / "sha256" / record.sha256[0:2] / record.sha256[2:4] / record.sha256

    # Overwrite bytes in place after open_verified returned the open descriptor (D9).
    os.chmod(obj_path, 0o644)
    with open(obj_path, "r+b") as writer:
        writer.seek(payload_size - 16)
        writer.write(b"Z" * 16)
        writer.flush()
    os.chmod(obj_path, 0o444)

    received = bytearray()
    with caplog.at_level(logging.WARNING), pytest.raises(AssetError) as caught:
        for chunk in content.iter_chunks():
            received.extend(chunk)

    assert caught.value.code == "internal_error"
    assert caught.value.status_code == 500
    assert len(received) < record.byte_size
    assert content.stream.closed is True
    assert any("asset integrity failure" in rec.getMessage() for rec in caplog.records)


def test_large_20mib_streaming_round_trip(
    owner_engine: Engine,
    tmp_path: Path,
) -> None:
    blob_root = tmp_path / "blobs"
    blob_root.mkdir()
    store = LocalFsBlobStore(blob_root)
    service = AssetService(CaptureUnitOfWorkFactory(owner_engine), store)

    # 20 MiB deterministic payload streamed in 64 KiB chunks.
    block = bytes(range(256)) * 256  # 64 KiB
    total_blocks = 320  # 20 MiB
    expected_hasher = hashlib.sha256()
    buf = io.BytesIO()
    for _ in range(total_blocks):
        buf.write(block)
        expected_hasher.update(block)
    buf.seek(0)
    expected_digest = expected_hasher.hexdigest()

    record, created = service.register(
        buf,
        media_type="image/tiff",
        first_registered_role="rgb",
        width_px=2048,
        height_px=2048,
        expected_sha256=expected_digest,
    )
    assert created is True
    assert record.byte_size == 20 * 1024 * 1024

    content = service.open_image(expected_digest)
    read_hasher = hashlib.sha256()
    read_bytes = 0
    chunk_count = 0
    for chunk in content.iter_chunks():
        assert len(chunk) <= 64 * 1024
        read_hasher.update(chunk)
        read_bytes += len(chunk)
        chunk_count += 1

    assert chunk_count == total_blocks
    assert read_bytes == 20 * 1024 * 1024
    assert read_hasher.hexdigest() == expected_digest
    assert content.stream.closed is True


def test_ac4_ac5_parent_dir_fsync_failure_latches_register_and_new_store_recovers(
    owner_engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    blob_root = tmp_path / "blobs"
    blob_root.mkdir()
    store = LocalFsBlobStore(blob_root)
    factory = CaptureUnitOfWorkFactory(owner_engine)
    service = AssetService(factory, store)

    payload = b"service-ac4-parent-ab-fsync-eio-bytes"
    digest = _sha256(payload)
    sha_dir = blob_root / "sha256"
    ab_dir = sha_dir / digest[0:2]
    cd_dir = ab_dir / digest[2:4]
    final_path = cd_dir / digest

    real_open = os.open
    real_fsync = os.fsync
    real_close = os.close
    open_dir_fds: dict[int, Path] = {}
    fsynced_dirs: list[Path] = []

    def _open_tracking_dirs(
        path: str | bytes | os.PathLike[str] | os.PathLike[bytes],
        flags: int,
        mode: int = 0o777,
        *,
        dir_fd: int | None = None,
    ) -> int:
        fd = (
            real_open(path, flags, mode)
            if dir_fd is None
            else real_open(path, flags, mode, dir_fd=dir_fd)
        )
        if flags & os.O_DIRECTORY:
            open_dir_fds[fd] = Path(os.fsdecode(path))
        return fd

    def _fsync_failing_on_ab(fd: int) -> None:
        dir_path = open_dir_fds.get(fd)
        if dir_path == ab_dir:
            raise OSError(errno.EIO, "simulated parent ab/ fsync EIO")
        real_fsync(fd)
        if dir_path is not None:
            fsynced_dirs.append(dir_path)

    def _close_tracking_dirs(fd: int) -> None:
        open_dir_fds.pop(fd, None)
        real_close(fd)

    monkeypatch.setattr(os, "open", _open_tracking_dirs)
    monkeypatch.setattr(os, "fsync", _fsync_failing_on_ab)
    monkeypatch.setattr(os, "close", _close_tracking_dirs)

    _assert_asset_error(
        "blob_store_unavailable",
        503,
        lambda: service.register(
            io.BytesIO(payload),
            media_type="image/png",
            first_registered_role="rgb",
            width_px=32,
            height_px=32,
            expected_sha256=digest,
        ),
    )
    assert fsynced_dirs == [cd_dir]
    assert final_path.is_file()
    assert _count_assets(owner_engine) == 0
    assert store.check_ready() is False

    # Restore syscalls: retry on the latched store still yields 503 with no staging file or row.
    monkeypatch.setattr(os, "open", real_open)
    monkeypatch.setattr(os, "fsync", real_fsync)
    monkeypatch.setattr(os, "close", real_close)

    _assert_asset_error(
        "blob_store_unavailable",
        503,
        lambda: service.register(
            io.BytesIO(payload),
            media_type="image/png",
            first_registered_role="rgb",
            width_px=32,
            height_px=32,
            expected_sha256=digest,
        ),
    )
    assert _count_assets(owner_engine) == 0
    assert list((blob_root / "staging").iterdir()) == []

    # AC5: new store instance on the same root converges and registers one row.
    fsynced_dirs.clear()

    def _fsync_spy_only(fd: int) -> None:
        dir_path = open_dir_fds.get(fd)
        real_fsync(fd)
        if dir_path is not None:
            fsynced_dirs.append(dir_path)

    monkeypatch.setattr(os, "open", _open_tracking_dirs)
    monkeypatch.setattr(os, "fsync", _fsync_spy_only)
    monkeypatch.setattr(os, "close", _close_tracking_dirs)

    recovered_service = AssetService(factory, LocalFsBlobStore(blob_root))
    record, created = recovered_service.register(
        io.BytesIO(payload),
        media_type="image/png",
        first_registered_role="rgb",
        width_px=32,
        height_px=32,
        expected_sha256=digest,
    )
    assert created is True
    assert record.sha256 == digest
    assert _count_assets(owner_engine) == 1
    assert fsynced_dirs == [cd_dir, ab_dir, sha_dir, blob_root]


def test_source_manifest_reader_is_scoped_to_octet_stream(
    owner_engine: Engine,
    tmp_path: Path,
) -> None:
    blob_root = tmp_path / "blobs"
    blob_root.mkdir()
    service = AssetService(CaptureUnitOfWorkFactory(owner_engine), LocalFsBlobStore(blob_root))
    image = b"\x89PNG\r\n\x1a\nsource-manifest-scope-image"
    manifest = b'{"dataset":"replay"}'
    image_sha, manifest_sha = _sha256(image), _sha256(manifest)
    service.register(
        io.BytesIO(image),
        media_type="image/png",
        first_registered_role="rgb",
        width_px=1,
        height_px=1,
        expected_sha256=image_sha,
    )
    service.register(
        io.BytesIO(manifest),
        media_type=SOURCE_MANIFEST_MEDIA_TYPE,
        first_registered_role="source_manifest",
        expected_sha256=manifest_sha,
    )

    with service.open_source_manifest(manifest_sha) as content:
        assert b"".join(content.iter_chunks()) == manifest
        assert content.record.media_type == "application/octet-stream"
    with service.open_image(image_sha) as content:
        assert b"".join(content.iter_chunks()) == image
    # Neither reader widens the other's media-type scope.
    _assert_asset_error("not_found", 404, lambda: service.open_image(manifest_sha))
    _assert_asset_error("not_found", 404, lambda: service.open_source_manifest(image_sha))
    _assert_asset_error("not_found", 404, lambda: service.open_source_manifest("0" * 64))
