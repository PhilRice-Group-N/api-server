"""Unit and durability tests for storage_contract and LocalFsBlobStore."""

from __future__ import annotations

import errno
import hashlib
import io
import logging
import os
import shutil
import stat
import threading
from collections import defaultdict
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

    assert store.check_ready() is False
    with pytest.raises(BlobStoreUnavailable):
        store.put(io.BytesIO(payload), expected_sha256=digest)
    assert list((tmp_path / "staging").iterdir()) == []

    recovered_store = LocalFsBlobStore(tmp_path)
    retry = recovered_store.put(io.BytesIO(payload), expected_sha256=digest)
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

    # Created path (D15): object fsynced before link, then cd -> ab -> sha256 -> root.
    assert fsynced_inodes == [obj_ino, cd_ino, ab_ino, sha_ino, root_ino]
    assert fsynced_inodes[-4:] == [cd_ino, ab_ino, sha_ino, root_ino]

    # Existing path (D15): staging file fsynced, then full publication chain fsynced by this writer.
    fsynced_inodes.clear()
    second = store.put(io.BytesIO(payload))
    assert second.created is False
    assert len(fsynced_inodes) == 5
    assert fsynced_inodes[-4:] == [cd_ino, ab_ino, sha_ino, root_ino]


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
    root_ino = os.lstat(root).st_ino
    sha_ino = os.lstat(root / "sha256").st_ino
    ab_ino = os.lstat(ab_path).st_ino
    cd_ino = os.lstat(ab_path / digest[2:4]).st_ino
    obj_ino = os.lstat(ab_path / digest[2:4] / digest).st_ino
    assert fsynced_inodes == [obj_ino, cd_ino, ab_ino, sha_ino, root_ino]
    assert fsynced_inodes[-4:] == [cd_ino, ab_ino, sha_ino, root_ino]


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


class _DirFsyncSpy:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.open_dir_fds: dict[int, Path] = {}
        self.fsynced_dirs: list[Path] = []
        self.by_thread: dict[int, list[Path]] = defaultdict(list)
        self.events: list[tuple[str, Path]] = []

    def clear(self) -> None:
        with self.lock:
            self.fsynced_dirs.clear()
            self.by_thread.clear()
            self.events.clear()


def _install_dir_fsync_spy(
    monkeypatch: pytest.MonkeyPatch,
    *,
    fail_on_dir: Path | None = None,
) -> _DirFsyncSpy:
    spy = _DirFsyncSpy()
    real_open = os.open
    real_fsync = os.fsync
    real_close = os.close
    real_link = os.link

    def _open(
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
            with spy.lock:
                spy.open_dir_fds[fd] = Path(os.fsdecode(path))
        return fd

    def _link(
        src: str | bytes | os.PathLike[str] | os.PathLike[bytes],
        dst: str | bytes | os.PathLike[str] | os.PathLike[bytes],
    ) -> None:
        real_link(src, dst)
        with spy.lock:
            spy.events.append(("link", Path(os.fsdecode(dst))))

    def _fsync(fd: int) -> None:
        with spy.lock:
            dir_path = spy.open_dir_fds.get(fd)
        if fail_on_dir is not None and dir_path == fail_on_dir:
            raise OSError(errno.EIO, f"simulated EIO syncing {dir_path}")
        real_fsync(fd)
        if dir_path is not None:
            tid = threading.get_ident()
            with spy.lock:
                spy.fsynced_dirs.append(dir_path)
                spy.by_thread[tid].append(dir_path)
                spy.events.append(("fsync_dir", dir_path))

    def _close(fd: int) -> None:
        with spy.lock:
            spy.open_dir_fds.pop(fd, None)
        real_close(fd)

    monkeypatch.setattr(os, "open", _open)
    monkeypatch.setattr(os, "link", _link)
    monkeypatch.setattr(os, "fsync", _fsync)
    monkeypatch.setattr(os, "close", _close)
    return spy


def test_ac1_fresh_hierarchy_fsyncs_full_publication_chain_after_link(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "blobs"
    root.mkdir()
    store = LocalFsBlobStore(root)
    payload = b"ac1-fresh-hierarchy-payload"
    digest = _sha256(payload)

    spy = _install_dir_fsync_spy(monkeypatch)
    res = store.put(io.BytesIO(payload), expected_sha256=digest)
    assert res.created is True

    sha_dir = root / "sha256"
    ab_dir = sha_dir / digest[0:2]
    cd_dir = ab_dir / digest[2:4]
    final_path = cd_dir / digest

    assert spy.events == [
        ("link", final_path),
        ("fsync_dir", cd_dir),
        ("fsync_dir", ab_dir),
        ("fsync_dir", sha_dir),
        ("fsync_dir", root),
    ]


def test_ac2_preexisting_hierarchy_and_existing_object_fsync_full_chain(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "blobs"
    payload = b"ac2-preexisting-unfsynced-hierarchy"
    digest = _sha256(payload)

    sha_dir = root / "sha256"
    ab_dir = sha_dir / digest[0:2]
    cd_dir = ab_dir / digest[2:4]
    (root / "staging").mkdir(parents=True)
    cd_dir.mkdir(parents=True)

    store = LocalFsBlobStore(root)
    spy = _install_dir_fsync_spy(monkeypatch)
    expected_chain = [cd_dir, ab_dir, sha_dir, root]

    first = store.put(io.BytesIO(payload), expected_sha256=digest)
    assert first.created is True
    assert spy.fsynced_dirs == expected_chain

    spy.clear()
    second = store.put(io.BytesIO(payload), expected_sha256=digest)
    assert second.created is False
    assert spy.fsynced_dirs == expected_chain


def test_ac3_concurrent_eight_threads_each_fsync_full_chain(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "blobs"
    root.mkdir()
    store = LocalFsBlobStore(root)
    payload = b"ac3-concurrent-eight-thread-chain-" * 1024
    digest = _sha256(payload)

    spy = _install_dir_fsync_spy(monkeypatch)
    barrier = threading.Barrier(8)
    outcomes: list[tuple[int, bool]] = []
    errors: list[BaseException] = []
    out_lock = threading.Lock()

    def _worker() -> None:
        tid = threading.get_ident()
        try:
            barrier.wait(timeout=10.0)
            res = store.put(io.BytesIO(payload), expected_sha256=digest)
            with out_lock:
                outcomes.append((tid, res.created))
        except BaseException as exc:  # pragma: no cover - collected for assertion
            with out_lock:
                errors.append(exc)

    threads = [threading.Thread(target=_worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15.0)

    assert errors == []
    assert len(outcomes) == 8
    assert sum(1 for _, created in outcomes if created) == 1

    sha_dir = root / "sha256"
    ab_dir = sha_dir / digest[0:2]
    cd_dir = ab_dir / digest[2:4]
    expected_chain = [cd_dir, ab_dir, sha_dir, root]
    for tid, _ in outcomes:
        assert spy.by_thread[tid] == expected_chain

    final_path = cd_dir / digest
    stored_files = [p for p in sha_dir.rglob("*") if p.is_file()]
    assert stored_files == [final_path]


def test_ac4_ac5_parent_dir_fsync_failure_latches_store_and_new_instance_converges(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    root = tmp_path / "blobs"
    root.mkdir()
    store = LocalFsBlobStore(root)
    payload = b"ac4-parent-ab-fsync-eio-payload"
    digest = _sha256(payload)

    sha_dir = root / "sha256"
    ab_dir = sha_dir / digest[0:2]
    cd_dir = ab_dir / digest[2:4]
    final_path = cd_dir / digest

    real_open = os.open
    real_fsync = os.fsync
    real_close = os.close
    real_link = os.link

    spy = _install_dir_fsync_spy(monkeypatch, fail_on_dir=ab_dir)

    with caplog.at_level(logging.ERROR), pytest.raises(BlobStoreUnavailable) as exc_info:
        store.put(io.BytesIO(payload), expected_sha256=digest)

    assert str(tmp_path) not in str(exc_info.value)
    assert spy.fsynced_dirs == [cd_dir]
    error_logs = [rec.getMessage() for rec in caplog.records if rec.levelno == logging.ERROR]
    assert len(error_logs) == 1
    assert str(root) not in error_logs[0]
    assert str(tmp_path) not in error_logs[0]

    # Linked object stays in place (D14) and open_verified continues to work (D16).
    assert final_path.is_file()
    with store.open_verified(digest) as stream:
        assert stream.read() == payload

    monkeypatch.setattr(os, "open", real_open)
    monkeypatch.setattr(os, "fsync", real_fsync)
    monkeypatch.setattr(os, "close", real_close)
    monkeypatch.setattr(os, "link", real_link)

    # Latch is sticky: check_ready() is False, and next put raises without creating a staging file.
    assert store.check_ready() is False

    staging_opens: list[Path] = []

    def _spy_open_after_latch(
        path: str | bytes | os.PathLike[str] | os.PathLike[bytes],
        flags: int,
        mode: int = 0o777,
        *,
        dir_fd: int | None = None,
    ) -> int:
        p = Path(os.fsdecode(path))
        if p.suffix == ".tmp":
            staging_opens.append(p)
        return (
            real_open(path, flags, mode)
            if dir_fd is None
            else real_open(path, flags, mode, dir_fd=dir_fd)
        )

    monkeypatch.setattr(os, "open", _spy_open_after_latch)
    with pytest.raises(BlobStoreUnavailable):
        store.put(io.BytesIO(b"blocked-while-latched"))
    assert staging_opens == []
    assert list((root / "staging").iterdir()) == []
    monkeypatch.setattr(os, "open", real_open)

    # AC5: new store instance on the same root converges (behavioural check only).
    recovery_spy = _install_dir_fsync_spy(monkeypatch)
    recovered_store = LocalFsBlobStore(root)
    converged = recovered_store.put(io.BytesIO(payload), expected_sha256=digest)
    assert converged.created is False
    assert converged.sha256 == digest
    assert converged.byte_size == len(payload)
    assert recovery_spy.fsynced_dirs == [cd_dir, ab_dir, sha_dir, root]


def test_check_ready_fsync_failure_also_trips_sticky_latch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    root = tmp_path / "blobs"
    root.mkdir()
    store = LocalFsBlobStore(root)

    real_fsync = os.fsync

    def _failing_fsync(_fd: int) -> None:
        raise OSError(errno.EIO, f"probe fsync failure at {root}")

    monkeypatch.setattr(os, "fsync", _failing_fsync)
    with caplog.at_level(logging.ERROR):
        assert store.check_ready() is False

    error_logs = [rec.getMessage() for rec in caplog.records if rec.levelno == logging.ERROR]
    assert len(error_logs) == 1
    assert str(root) not in error_logs[0]

    monkeypatch.setattr(os, "fsync", real_fsync)
    assert store.check_ready() is False
    with pytest.raises(BlobStoreUnavailable):
        store.put(io.BytesIO(b"still-latched"))
    assert list((root / "staging").iterdir()) == []


def test_ac6_readiness_cache_ttl_latch_root_removal_and_uncached_failures(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = [100.0]
    monkeypatch.setattr("app.storage.local_fs.time.monotonic", lambda: now[0])

    # 1. TTL > 0: failed probe is never cached, successful probe is cached for TTL.
    root = tmp_path / "cached-blobs"
    root.mkdir()
    store = LocalFsBlobStore(root, ready_cache_seconds=5.0)

    probe_calls = 0
    real_probe = store._probe_ready

    def _counted_probe() -> bool:
        nonlocal probe_calls
        probe_calls += 1
        return real_probe()

    monkeypatch.setattr(store, "_probe_ready", _counted_probe)

    real_link = os.link

    def _failing_link(
        _src: str | bytes | os.PathLike[str] | os.PathLike[bytes],
        _dst: str | bytes | os.PathLike[str] | os.PathLike[bytes],
    ) -> None:
        raise OSError(errno.EIO, "transient link probe failure")

    monkeypatch.setattr(os, "link", _failing_link)
    assert store.check_ready() is False
    assert probe_calls == 1

    # Failure was not cached: next call within TTL probes again and succeeds.
    monkeypatch.setattr(os, "link", real_link)
    now[0] = 100.5
    assert store.check_ready() is True
    assert probe_calls == 2

    # Second call within TTL uses cached readiness without probing again.
    now[0] = 104.0
    assert store.check_ready() is True
    assert probe_calls == 2

    # After TTL expires, check_ready probes again.
    now[0] = 106.0
    assert store.check_ready() is True
    assert probe_calls == 3

    # Root removed within TTL -> False immediately without probing.
    now[0] = 107.0
    shutil.rmtree(root)
    assert store.check_ready() is False
    assert probe_calls == 3

    # Recreate root, warm cache, then trip latch -> False immediately without probing.
    root.mkdir()
    now[0] = 107.5
    assert store.check_ready() is True
    assert probe_calls == 4

    real_fsync = os.fsync
    monkeypatch.setattr(
        os,
        "fsync",
        lambda _fd: (_ for _ in ()).throw(OSError(errno.EIO, "fsync failure")),
    )
    with pytest.raises(BlobStoreUnavailable):
        store.put(io.BytesIO(b"trip-latch"))
    monkeypatch.setattr(os, "fsync", real_fsync)

    now[0] = 108.0
    assert store.check_ready() is False
    assert probe_calls == 4

    # 2. TTL 0 (default): probes on every check_ready() call.
    ttl_zero_root = tmp_path / "ttl-zero-blobs"
    ttl_zero_root.mkdir()
    ttl_zero_store = LocalFsBlobStore(ttl_zero_root)
    zero_probes = 0
    real_zero_probe = ttl_zero_store._probe_ready

    def _counted_zero_probe() -> bool:
        nonlocal zero_probes
        zero_probes += 1
        return real_zero_probe()

    monkeypatch.setattr(ttl_zero_store, "_probe_ready", _counted_zero_probe)
    assert ttl_zero_store.check_ready() is True
    assert ttl_zero_store.check_ready() is True
    assert zero_probes == 2
