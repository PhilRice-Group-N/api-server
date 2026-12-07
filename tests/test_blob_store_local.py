"""Unit and durability tests for storage_contract and LocalFsBlobStore."""

from __future__ import annotations

import errno
import hashlib
import io
import os
import stat
import threading
from pathlib import Path

import pytest

from app.domain.storage_contract import (
    BlobHashMismatch,
    BlobIntegrityError,
    BlobNotFound,
    BlobStoreError,
    BlobStoreUnavailable,
    EmptyBlob,
    InvalidBlobKey,
    is_valid_sha256,
    object_key,
)
from app.storage.local_fs import LocalFsBlobStore


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


INVALID_KEYS: tuple[str, ...] = (
    "",
    "a" * 63,
    "a" * 65,
    "A" * 64,
    "../" + "a" * 61,
    "a" * 30 + "/" + "a" * 33,
    "a" * 63 + "\x00",
    "a" * 63 + " ",
    " " + "a" * 63,
    "a" * 64 + "\n",
    "g" * 64,
)


def test_storage_contract_key_validation_and_static_messages(tmp_path: Path) -> None:
    payload = b"grainvision-rice-kernel-image"
    digest = _sha256(payload)

    assert is_valid_sha256(digest) is True
    assert object_key(digest) == f"sha256/{digest[0:2]}/{digest[2:4]}/{digest}"

    for bad_key in INVALID_KEYS:
        assert is_valid_sha256(bad_key) is False
        with pytest.raises(InvalidBlobKey) as exc_info:
            object_key(bad_key)
        assert bad_key.strip() == "" or bad_key not in str(exc_info.value)

    store = LocalFsBlobStore(tmp_path)
    assert store.backend_name == "local_fs"
    assert str(tmp_path) not in repr(store)
    assert str(tmp_path) not in str(store)

    for err_cls in (
        BlobStoreError,
        InvalidBlobKey,
        EmptyBlob,
        BlobHashMismatch,
        BlobNotFound,
        BlobIntegrityError,
        BlobStoreUnavailable,
    ):
        err = err_cls()
        assert isinstance(err, BlobStoreError)
        assert str(err) == err_cls.MESSAGE
        assert str(tmp_path) not in repr(err)


@pytest.mark.parametrize("bad_key", INVALID_KEYS)
def test_invalid_keys_rejected_before_filesystem_access(
    bad_key: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    missing_root = tmp_path / "never-touched"
    store = LocalFsBlobStore(missing_root)

    def _forbid_fs(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("filesystem must not be accessed for invalid keys")

    monkeypatch.setattr(os, "lstat", _forbid_fs)
    monkeypatch.setattr(os, "open", _forbid_fs)

    with pytest.raises(InvalidBlobKey):
        store.open_verified(bad_key)

    with pytest.raises(InvalidBlobKey):
        store.put(io.BytesIO(b"valid-bytes"), expected_sha256=bad_key)


def test_put_and_open_verified_round_trip_mode_and_idempotence(tmp_path: Path) -> None:
    store = LocalFsBlobStore(tmp_path)
    payload = b"immutable-raw-capture-" * 131072  # > 2.7 MiB across multiple 1 MiB chunks
    digest = _sha256(payload)

    first = store.put(io.BytesIO(payload), expected_sha256=digest)
    assert first.sha256 == digest
    assert first.byte_size == len(payload)
    assert first.created is True

    expected_path = tmp_path / "sha256" / digest[0:2] / digest[2:4] / digest
    assert expected_path.is_file()
    file_st = os.lstat(expected_path)
    assert stat.S_IMODE(file_st.st_mode) == 0o444
    assert file_st.st_nlink == 1
    assert list((tmp_path / "staging").iterdir()) == []

    second = store.put(io.BytesIO(payload))
    assert second.sha256 == digest
    assert second.byte_size == len(payload)
    assert second.created is False
    assert list((tmp_path / "staging").iterdir()) == []
    stored_files = [p for p in (tmp_path / "sha256").rglob("*") if p.is_file()]
    assert stored_files == [expected_path]

    with store.open_verified(digest) as handle:
        assert handle.tell() == 0
        assert handle.read() == payload


def test_empty_blob_and_hash_mismatch_leave_nothing_behind(tmp_path: Path) -> None:
    store = LocalFsBlobStore(tmp_path)

    with pytest.raises(EmptyBlob):
        store.put(io.BytesIO(b""))

    wrong_expected = "0" * 64
    with pytest.raises(BlobHashMismatch):
        store.put(io.BytesIO(b"actual-content"), expected_sha256=wrong_expected)

    assert list((tmp_path / "staging").iterdir()) == []
    assert not (tmp_path / "sha256").exists()


def test_concurrent_identical_puts_converge(tmp_path: Path) -> None:
    store = LocalFsBlobStore(tmp_path)
    payload = b"concurrent-identical-grain-frame" * 4096
    digest = _sha256(payload)
    barrier = threading.Barrier(8)
    results = []
    errors: list[BaseException] = []
    lock = threading.Lock()

    def _worker() -> None:
        try:
            barrier.wait(timeout=10.0)
            res = store.put(io.BytesIO(payload), expected_sha256=digest)
            with lock:
                results.append(res)
        except BaseException as exc:  # pragma: no cover - collected for assertion
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=_worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15.0)

    assert errors == []
    assert len(results) == 8
    assert all(r.sha256 == digest and r.byte_size == len(payload) for r in results)
    assert sum(1 for r in results if r.created) == 1

    expected_path = tmp_path / "sha256" / digest[0:2] / digest[2:4] / digest
    stored_files = [p for p in (tmp_path / "sha256").rglob("*") if p.is_file()]
    assert stored_files == [expected_path]
    assert list((tmp_path / "staging").iterdir()) == []


@pytest.mark.parametrize("fault_target", ["link", "fsync"])
def test_interrupted_write_leaves_no_object_or_staging_file(
    fault_target: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = LocalFsBlobStore(tmp_path)
    payload = b"interrupted-write-payload"
    digest = _sha256(payload)

    # Pre-create staging so an fsync fault targets the staging file write or publication.
    assert store.check_ready() is True

    if fault_target == "link":

        def _failing_link(src: os.PathLike[str], dst: os.PathLike[str]) -> None:
            raise OSError(errno.EIO, "simulated link I/O error")

        monkeypatch.setattr(os, "link", _failing_link)
    else:

        def _failing_fsync(fd: int) -> None:
            raise OSError(errno.EIO, "simulated fsync I/O error")

        monkeypatch.setattr(os, "fsync", _failing_fsync)

    with pytest.raises(BlobStoreUnavailable) as exc_info:
        store.put(io.BytesIO(payload), expected_sha256=digest)

    assert str(tmp_path) not in str(exc_info.value)
    expected_path = tmp_path / "sha256" / digest[0:2] / digest[2:4] / digest
    assert not expected_path.exists()
    assert list((tmp_path / "staging").iterdir()) == []

    # A stray .tmp in staging is never visible through open_verified.
    stray_tmp = tmp_path / "staging" / f"{digest}.tmp"
    stray_tmp.write_bytes(payload)
    with pytest.raises(BlobNotFound):
        store.open_verified(digest)


def test_post_link_final_dir_fsync_failure_leaves_verified_object_and_converges(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = LocalFsBlobStore(tmp_path)
    payload = b"post-link-dir-fsync-failure-payload"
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

    with pytest.raises(BlobStoreUnavailable) as exc_info:
        store.put(io.BytesIO(payload), expected_sha256=digest)

    assert str(tmp_path) not in str(exc_info.value)
    assert list((tmp_path / "staging").iterdir()) == []

    expected_path = tmp_path / "sha256" / digest[0:2] / digest[2:4] / digest
    assert expected_path.is_file()
    assert stat.S_IMODE(os.lstat(expected_path).st_mode) == 0o444
    with store.open_verified(digest) as handle:
        assert handle.read() == payload

    monkeypatch.setattr(os, "link", real_link)
    monkeypatch.setattr(os, "fsync", real_fsync)

    retry = store.put(io.BytesIO(payload), expected_sha256=digest)
    assert retry.sha256 == digest
    assert retry.byte_size == len(payload)
    assert retry.created is False
    assert list((tmp_path / "staging").iterdir()) == []


@pytest.mark.parametrize(
    "link_errno",
    [errno.EXDEV, errno.EPERM, errno.ENOTSUP, errno.EMLINK],
)
def test_cross_device_or_unsupported_link_raises_unavailable_without_fallback(
    link_errno: int,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = LocalFsBlobStore(tmp_path)
    payload = b"same-fs-enforced-payload"
    digest = _sha256(payload)

    def _exdev_link(src: os.PathLike[str], dst: os.PathLike[str]) -> None:
        raise OSError(link_errno, "hardlink rejected")

    monkeypatch.setattr(os, "link", _exdev_link)

    with pytest.raises(BlobStoreUnavailable):
        store.put(io.BytesIO(payload))

    assert not (tmp_path / "sha256" / digest[0:2] / digest[2:4] / digest).exists()
    assert list((tmp_path / "staging").iterdir()) == []
    assert store.check_ready() is False
    assert list((tmp_path / "staging").iterdir()) == []
    assert [p for p in (tmp_path / "sha256").rglob("*") if not p.is_dir()] == []


def test_st_dev_mismatch_between_staging_and_sha256_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = LocalFsBlobStore(tmp_path)
    assert store.check_ready() is True

    real_stat = os.stat
    sha_root = tmp_path / "sha256"

    class _FakeStat:
        def __init__(self, wrapped: os.stat_result, st_dev: int) -> None:
            self._wrapped = wrapped
            self.st_dev = st_dev

        def __getattr__(self, name: str) -> object:
            return getattr(self._wrapped, name)

    def _patched_stat(path: os.PathLike[str] | int, *args: object, **kwargs: object) -> object:
        res = real_stat(path, *args, **kwargs)
        if not isinstance(path, int) and Path(path) == sha_root:
            return _FakeStat(res, res.st_dev + 999)
        return res

    monkeypatch.setattr(os, "stat", _patched_stat)

    assert store.check_ready() is False
    with pytest.raises(BlobStoreUnavailable):
        store.put(io.BytesIO(b"device-mismatch"))
    assert list((tmp_path / "staging").iterdir()) == []


def test_corrupt_existing_object_rejected_and_left_untouched(tmp_path: Path) -> None:
    store = LocalFsBlobStore(tmp_path)
    payload = b"authentic-capture-bytes"
    digest = _sha256(payload)

    store.put(io.BytesIO(payload))
    final_path = tmp_path / "sha256" / digest[0:2] / digest[2:4] / digest
    os.chmod(final_path, 0o644)
    final_path.write_bytes(b"tampered-corrupt-bytes")
    os.chmod(final_path, 0o444)

    with pytest.raises(BlobIntegrityError):
        store.open_verified(digest)

    with pytest.raises(BlobIntegrityError):
        store.put(io.BytesIO(payload), expected_sha256=digest)

    assert final_path.read_bytes() == b"tampered-corrupt-bytes"
    assert list((tmp_path / "staging").iterdir()) == []


def test_symlinks_at_intermediate_dir_or_object_address_raise_integrity_error(
    tmp_path: Path,
) -> None:
    root = tmp_path / "blobs"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    secret_file = outside / "secret.bin"
    secret_bytes = b"outside-secret-file"
    secret_file.write_bytes(secret_bytes)

    store = LocalFsBlobStore(root)

    # 1. Symlink planted at sha256/ab (D8)
    payload_a = b"payload-for-dir-symlink-check"
    digest_a = _sha256(payload_a)
    sha_dir = root / "sha256"
    sha_dir.mkdir()
    (sha_dir / digest_a[0:2]).symlink_to(outside, target_is_directory=True)

    with pytest.raises(BlobIntegrityError):
        store.put(io.BytesIO(payload_a))
    assert list(outside.iterdir()) == [secret_file]

    with pytest.raises(BlobIntegrityError):
        store.open_verified(digest_a)

    # 2. Symlink planted at content address sha256/ab/cd/<h> (AC7)
    digest_b = _sha256(secret_bytes)
    if digest_b[0:2] == digest_a[0:2]:
        (sha_dir / digest_a[0:2]).unlink()
    parent_b = sha_dir / digest_b[0:2] / digest_b[2:4]
    parent_b.mkdir(parents=True, exist_ok=True)
    (parent_b / digest_b).symlink_to(secret_file)

    with pytest.raises(BlobIntegrityError):
        store.open_verified(digest_b)

    with pytest.raises(BlobIntegrityError):
        store.put(io.BytesIO(secret_bytes))
    assert secret_file.read_bytes() == secret_bytes


def test_directory_fsync_protocol_on_created_and_existing_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "blobs"
    root.mkdir()
    store = LocalFsBlobStore(root)
    payload = b"fsync-protocol-verification"
    digest = _sha256(payload)

    real_fsync = os.fsync
    fsynced_inodes: list[int] = []

    def _spy_fsync(fd: int) -> None:
        fsynced_inodes.append(os.fstat(fd).st_ino)
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", _spy_fsync)

    first = store.put(io.BytesIO(payload))
    assert first.created is True

    root_ino = os.lstat(root).st_ino
    sha_ino = os.lstat(root / "sha256").st_ino
    ab_ino = os.lstat(root / "sha256" / digest[0:2]).st_ino
    cd_ino = os.lstat(root / "sha256" / digest[0:2] / digest[2:4]).st_ino
    obj_ino = os.lstat(root / "sha256" / digest[0:2] / digest[2:4] / digest).st_ino

    # Created path: root fsynced for staging/ and sha256/, sha256 for ab/, ab for cd/,
    # object file fsynced, and final directory cd/ fsynced after os.link.
    assert fsynced_inodes.count(root_ino) == 2
    assert sha_ino in fsynced_inodes
    assert ab_ino in fsynced_inodes
    assert obj_ino in fsynced_inodes
    assert fsynced_inodes[-1] == cd_ino

    # Existing path: final directory cd/ is still fsynced before returning (D2, D8).
    fsynced_inodes.clear()
    second = store.put(io.BytesIO(payload))
    assert second.created is False
    assert fsynced_inodes[-1] == cd_ino


def test_directory_mkdir_race_still_fsyncs_parent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "blobs"
    root.mkdir()
    store = LocalFsBlobStore(root)
    payload = b"concurrent-mkdir-race-bytes"
    digest = _sha256(payload)

    real_mkdir = os.mkdir
    real_fsync = os.fsync
    fsynced_inodes: list[int] = []
    ab_path = root / "sha256" / digest[0:2]

    def _racing_mkdir(path: os.PathLike[str], mode: int = 0o777) -> None:
        real_mkdir(path, mode)
        if Path(path) == ab_path:
            raise FileExistsError(errno.EEXIST, "simulated concurrent mkdir", str(path))

    def _spy_fsync(fd: int) -> None:
        fsynced_inodes.append(os.fstat(fd).st_ino)
        real_fsync(fd)

    monkeypatch.setattr(os, "mkdir", _racing_mkdir)
    monkeypatch.setattr(os, "fsync", _spy_fsync)

    res = store.put(io.BytesIO(payload))
    assert res.created is True
    sha_ino = os.lstat(root / "sha256").st_ino
    assert sha_ino in fsynced_inodes


def test_readiness_and_missing_root_behavior(tmp_path: Path) -> None:
    missing_root = tmp_path / "missing"
    missing_store = LocalFsBlobStore(missing_root)
    assert missing_store.check_ready() is False

    valid_hash = _sha256(b"any")
    with pytest.raises(BlobStoreUnavailable):
        missing_store.open_verified(valid_hash)
    with pytest.raises(BlobStoreUnavailable):
        missing_store.put(io.BytesIO(b"any"))

    file_root = tmp_path / "not-a-dir"
    file_root.write_bytes(b"file")
    assert LocalFsBlobStore(file_root).check_ready() is False

    ready_root = tmp_path / "ready"
    ready_root.mkdir()
    ready_store = LocalFsBlobStore(ready_root)
    assert ready_store.check_ready() is True
    assert list((ready_root / "staging").iterdir()) == []
    assert list((ready_root / "sha256").iterdir()) == []

    if os.geteuid() != 0:
        os.chmod(ready_root / "sha256", 0o555)
        try:
            assert ready_store.check_ready() is False
        finally:
            os.chmod(ready_root / "sha256", 0o755)
