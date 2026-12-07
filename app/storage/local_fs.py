"""Durable local content-addressed filesystem blob store.

Recovery boundary (D17):
- Linux may report a page-cache writeback error on ``fsync`` only once, so a later
  successful ``fsync`` does not prove that an earlier failed ``fsync`` became durable.
- Upon any file or directory ``fsync`` failure, ``LocalFsBlobStore`` latches fail-closed
  for the lifetime of the store instance; objects published around a failure are not
  proven durable.
- Verifying all referenced objects after a storage fault (a full re-hash scan against
  database references) belongs to the deferred S2 maintenance work.
"""

from __future__ import annotations

import errno
import hashlib
import logging
import os
import stat
import threading
import time
from pathlib import Path
from typing import BinaryIO, Final
from uuid import uuid4

from app.domain.capture_contract import StorageBackend
from app.domain.storage_contract import (
    BlobHashMismatch,
    BlobIntegrityError,
    BlobNotFound,
    BlobStoreError,
    BlobStoreUnavailable,
    EmptyBlob,
    InvalidBlobKey,
    PutResult,
    is_valid_sha256,
)

_CHUNK_SIZE: Final[int] = 1024 * 1024
_logger = logging.getLogger(__name__)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    total = len(view)
    written = 0
    while written < total:
        count = os.write(fd, view[written:])
        if count <= 0:
            raise BlobStoreUnavailable()
        written += count


def _require_root_dir(root: Path) -> None:
    try:
        st = os.lstat(root)
    except OSError:
        raise BlobStoreUnavailable() from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise BlobStoreUnavailable() from None


def _require_existing_child_dir(parent: Path, name: str) -> Path:
    child = parent / name
    try:
        st = os.lstat(child)
    except FileNotFoundError:
        raise BlobNotFound() from None
    except OSError as exc:
        if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
            raise BlobIntegrityError() from None
        raise BlobStoreUnavailable() from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise BlobIntegrityError()
    return child


def _ensure_child_dir(parent: Path, name: str) -> Path:
    child = parent / name
    try:
        st = os.lstat(child)
    except FileNotFoundError:
        try:
            os.mkdir(child, 0o755)
        except FileExistsError:
            try:
                raced_st = os.lstat(child)
            except OSError:
                raise BlobStoreUnavailable() from None
            if stat.S_ISLNK(raced_st.st_mode) or not stat.S_ISDIR(raced_st.st_mode):
                raise BlobIntegrityError() from None
            return child
        except OSError as exc:
            if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
                raise BlobIntegrityError() from None
            raise BlobStoreUnavailable() from None
        return child
    except OSError as exc:
        if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
            raise BlobIntegrityError() from None
        raise BlobStoreUnavailable() from None

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise BlobIntegrityError()
    return child


class LocalFsBlobStore:
    """Content-addressed local filesystem blob store using staging + hardlink publication."""

    def __init__(self, root: Path, *, ready_cache_seconds: float = 0.0) -> None:
        if ready_cache_seconds < 0.0:
            raise ValueError("ready_cache_seconds must be non-negative")
        self._root = Path(root)
        self._ready_cache_seconds = float(ready_cache_seconds)
        self._lock = threading.Lock()
        self._durability_failed = False
        self._ready_until: float | None = None

    def __repr__(self) -> str:
        return "LocalFsBlobStore()"

    @property
    def backend_name(self) -> StorageBackend:
        return "local_fs"

    def _is_durability_failed(self) -> bool:
        with self._lock:
            return self._durability_failed

    def _clear_ready_cache(self) -> None:
        with self._lock:
            self._ready_until = None

    def _trip_durability_latch(self) -> None:
        should_log = False
        with self._lock:
            if not self._durability_failed:
                self._durability_failed = True
                should_log = True
            self._ready_until = None
        if should_log:
            _logger.error(
                "local blob store fsync failed; store is latched unavailable until restart"
            )

    def _fsync_fd(self, fd: int) -> None:
        try:
            os.fsync(fd)
        except OSError:
            self._trip_durability_latch()
            raise BlobStoreUnavailable() from None

    def _fsync_dir(self, path: Path) -> None:
        try:
            dir_fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except OSError as exc:
            if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
                raise BlobIntegrityError() from None
            raise BlobStoreUnavailable() from None
        try:
            os.fsync(dir_fd)
        except OSError:
            self._trip_durability_latch()
            raise BlobStoreUnavailable() from None
        finally:
            try:
                os.close(dir_fd)
            except OSError:
                pass

    def _fsync_publication_chain(
        self,
        *,
        cd_dir: Path,
        ab_dir: Path,
        sha_root: Path,
    ) -> None:
        for directory in (cd_dir, ab_dir, sha_root, self._root):
            self._fsync_dir(directory)

    def put(
        self,
        source: BinaryIO,
        *,
        expected_sha256: str | None = None,
    ) -> PutResult:
        if expected_sha256 is not None and not is_valid_sha256(expected_sha256):
            raise InvalidBlobKey()
        if self._is_durability_failed():
            raise BlobStoreUnavailable()

        _require_root_dir(self._root)
        staging_dir = _ensure_child_dir(self._root, "staging")
        staging_path = staging_dir / f"{uuid4().hex}.tmp"

        fd: int | None = None
        staging_created = False
        try:
            try:
                fd = os.open(
                    staging_path,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o600,
                )
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise BlobIntegrityError() from None
                raise BlobStoreUnavailable() from None
            staging_created = True

            hasher = hashlib.sha256()
            byte_size = 0
            while True:
                chunk = source.read(_CHUNK_SIZE)
                if not chunk:
                    break
                _write_all(fd, chunk)
                hasher.update(chunk)
                byte_size += len(chunk)

            if byte_size == 0:
                raise EmptyBlob()

            digest = hasher.hexdigest()
            if expected_sha256 is not None and digest != expected_sha256:
                raise BlobHashMismatch()

            os.fchmod(fd, 0o444)
            self._fsync_fd(fd)
            os.close(fd)
            fd = None

            sha_root = _ensure_child_dir(self._root, "sha256")
            if os.stat(staging_dir).st_dev != os.stat(sha_root).st_dev:
                raise BlobStoreUnavailable()

            ab_dir = _ensure_child_dir(sha_root, digest[0:2])
            cd_dir = _ensure_child_dir(ab_dir, digest[2:4])
            final_path = cd_dir / digest

            try:
                os.link(staging_path, final_path)
            except FileExistsError:
                try:
                    verified = self.open_verified(digest)
                except BlobNotFound:
                    raise BlobStoreUnavailable() from None
                verified.close()
                self._fsync_publication_chain(
                    cd_dir=cd_dir,
                    ab_dir=ab_dir,
                    sha_root=sha_root,
                )
                created = False
            except OSError:
                raise BlobStoreUnavailable() from None
            else:
                self._fsync_publication_chain(
                    cd_dir=cd_dir,
                    ab_dir=ab_dir,
                    sha_root=sha_root,
                )
                created = True

            return PutResult(sha256=digest, byte_size=byte_size, created=created)
        except BlobStoreError:
            raise
        except OSError:
            raise BlobStoreUnavailable() from None
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if staging_created:
                try:
                    os.unlink(staging_path)
                except OSError:
                    pass

    def open_verified(self, sha256: str) -> BinaryIO:
        if not is_valid_sha256(sha256):
            raise InvalidBlobKey()

        _require_root_dir(self._root)
        sha_root = _require_existing_child_dir(self._root, "sha256")
        ab_dir = _require_existing_child_dir(sha_root, sha256[0:2])
        cd_dir = _require_existing_child_dir(ab_dir, sha256[2:4])
        final_path = cd_dir / sha256

        try:
            fd = os.open(final_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            raise BlobNotFound() from None
        except OSError as exc:
            if exc.errno in {errno.ELOOP, errno.EISDIR, errno.ENOTDIR}:
                raise BlobIntegrityError() from None
            raise BlobStoreUnavailable() from None

        try:
            stream = os.fdopen(fd, "rb")
        except OSError:
            try:
                os.close(fd)
            except OSError:
                pass
            raise BlobStoreUnavailable() from None

        try:
            file_st = os.fstat(stream.fileno())
            if not stat.S_ISREG(file_st.st_mode) or file_st.st_size == 0:
                raise BlobIntegrityError()

            hasher = hashlib.sha256()
            while True:
                chunk = stream.read(_CHUNK_SIZE)
                if not chunk:
                    break
                hasher.update(chunk)

            if hasher.hexdigest() != sha256:
                raise BlobIntegrityError()

            stream.seek(0)
            return stream
        except BlobStoreError:
            stream.close()
            raise
        except OSError:
            stream.close()
            raise BlobStoreUnavailable() from None
        except Exception:
            stream.close()
            raise

    def _probe_ready(self) -> bool:
        fd: int | None = None
        staging_created = False
        linked_created = False
        staging_probe: Path | None = None
        linked_probe: Path | None = None
        try:
            _require_root_dir(self._root)
            staging_dir = _ensure_child_dir(self._root, "staging")
            sha_root = _ensure_child_dir(self._root, "sha256")
            if os.stat(staging_dir).st_dev != os.stat(sha_root).st_dev:
                return False

            token = uuid4().hex
            staging_probe = staging_dir / f".probe-{token}.tmp"
            linked_probe = sha_root / f".probe-{token}"

            fd = os.open(
                staging_probe,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
            )
            staging_created = True
            _write_all(fd, b"probe")
            self._fsync_fd(fd)
            os.close(fd)
            fd = None

            os.link(staging_probe, linked_probe)
            linked_created = True
            self._fsync_dir(sha_root)

            os.unlink(linked_probe)
            linked_created = False
            os.unlink(staging_probe)
            staging_created = False
            return True
        except Exception:
            return False
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if linked_created and linked_probe is not None:
                try:
                    os.unlink(linked_probe)
                except OSError:
                    pass
            if staging_created and staging_probe is not None:
                try:
                    os.unlink(staging_probe)
                except OSError:
                    pass

    def check_ready(self) -> bool:
        if self._is_durability_failed():
            return False

        try:
            root_st = os.lstat(self._root)
        except OSError:
            self._clear_ready_cache()
            return False
        if stat.S_ISLNK(root_st.st_mode) or not stat.S_ISDIR(root_st.st_mode):
            self._clear_ready_cache()
            return False

        if self._ready_cache_seconds > 0.0:
            now = time.monotonic()
            with self._lock:
                if (
                    not self._durability_failed
                    and self._ready_until is not None
                    and now < self._ready_until
                ):
                    return True

        if not self._probe_ready():
            self._clear_ready_cache()
            return False

        if self._ready_cache_seconds > 0.0:
            expires_at = time.monotonic() + self._ready_cache_seconds
            with self._lock:
                if self._durability_failed:
                    self._ready_until = None
                    return False
                self._ready_until = expires_at
            return True

        return not self._is_durability_failed()


__all__ = ["LocalFsBlobStore"]
