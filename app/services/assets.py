"""Content-addressed asset registration and verified streaming reads."""

from __future__ import annotations

import hashlib
import logging
import tempfile
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from types import TracebackType
from typing import BinaryIO, Final, cast

from app.db.utc import utc_now
from app.domain.capture_contract import (
    AssetRecord,
    CaptureUnitOfWorkFactoryPort,
    UniquenessConflict,
)
from app.domain.identity_contract import StorageUnavailable
from app.domain.storage_contract import (
    BlobHashMismatch,
    BlobIntegrityError,
    BlobNotFound,
    BlobStore,
    BlobStoreUnavailable,
    EmptyBlob,
    InvalidBlobKey,
    is_valid_sha256,
)

logger = logging.getLogger(__name__)

_READ_CHUNK_SIZE: Final[int] = 1024 * 1024
_STREAM_CHUNK_SIZE: Final[int] = 64 * 1024
SOURCE_MANIFEST_MEDIA_TYPE: Final[str] = "application/octet-stream"
_SPOOL_MAX_BYTES: Final[int] = 8 * 1024 * 1024


@dataclass(slots=True)
class AssetError(Exception):
    """Typed service-layer asset failure mapped to canonical HTTP error envelopes."""

    code: str
    status_code: int
    message: str
    details: dict[str, object]


def _error(code: str, status: int, message: str, **details: object) -> AssetError:
    return AssetError(code, status, message, details)


def _validation_error(message: str = "Request validation failed.") -> AssetError:
    return _error("validation_error", 422, message)


def _hash_mismatch_error() -> AssetError:
    return _error(
        "asset_hash_mismatch",
        422,
        "Asset content digest does not match expected sha256.",
    )


def _not_found_error() -> AssetError:
    return _error("not_found", 404, "Asset was not found.")


def _immutable_error() -> AssetError:
    return _error("immutable_record", 409, "Asset record is immutable.")


def _blob_store_unavailable_error() -> AssetError:
    return _error("blob_store_unavailable", 503, "Blob storage is temporarily unavailable.")


def _database_error() -> AssetError:
    return _error("database_unavailable", 503, "The database is temporarily unavailable.")


def _internal_error() -> AssetError:
    return _error("internal_error", 500, "An unexpected storage error occurred.")


def _is_positive_optional_int(value: int | None) -> bool:
    if value is None:
        return True
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _verify_existing_asset(existing: AssetRecord, candidate: AssetRecord) -> AssetRecord:
    if existing.purged_at is not None:
        raise _immutable_error()
    if (
        existing.sha256 != candidate.sha256
        or existing.byte_size != candidate.byte_size
        or existing.media_type != candidate.media_type
        or existing.width_px != candidate.width_px
        or existing.height_px != candidate.height_px
        or existing.storage_backend != candidate.storage_backend
    ):
        raise _immutable_error()
    return existing


@dataclass(slots=True)
class AssetContent:
    """Verified asset metadata paired with an open, bounded byte stream."""

    record: AssetRecord
    stream: BinaryIO

    def close(self) -> None:
        self.stream.close()

    def __enter__(self) -> AssetContent:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
        /,
    ) -> None:
        self.close()

    def iter_chunks(self, chunk_size: int = _STREAM_CHUNK_SIZE) -> Iterator[bytes]:
        """Stream chunks while re-hashing and holding back the final chunk until verified."""
        if chunk_size <= 0:
            self.close()
            raise ValueError("chunk_size must be positive")

        hasher = hashlib.sha256()
        total_bytes = 0
        pending: bytes | None = None
        try:
            while True:
                chunk = self.stream.read(chunk_size)
                if not chunk:
                    break
                hasher.update(chunk)
                total_bytes += len(chunk)
                if pending is not None:
                    yield pending
                pending = chunk

            if (
                pending is None
                or total_bytes != self.record.byte_size
                or hasher.hexdigest() != self.record.sha256
            ):
                logger.warning("asset integrity failure: sha256=%s", self.record.sha256)
                raise _internal_error()

            yield pending
        except AssetError:
            raise
        except OSError:
            raise _blob_store_unavailable_error() from None
        finally:
            self.close()


class AssetService:
    """Coordinate durable blob writes before assets-table commits and verified image reads."""

    def __init__(self, factory: CaptureUnitOfWorkFactoryPort, store: BlobStore) -> None:
        self._factory = factory
        self._store = store

    def register(
        self,
        source: BinaryIO,
        *,
        media_type: str,
        first_registered_role: str,
        width_px: int | None = None,
        height_px: int | None = None,
        expected_sha256: str | None = None,
    ) -> tuple[AssetRecord, bool]:
        if not isinstance(media_type, str) or not media_type.strip():
            raise _validation_error()
        if not isinstance(first_registered_role, str) or not first_registered_role.strip():
            raise _validation_error()
        if not _is_positive_optional_int(width_px) or not _is_positive_optional_int(height_px):
            raise _validation_error()
        if expected_sha256 is not None and not is_valid_sha256(expected_sha256):
            raise _validation_error()

        with tempfile.SpooledTemporaryFile(max_size=_SPOOL_MAX_BYTES, mode="w+b") as spool:
            hasher = hashlib.sha256()
            byte_size = 0
            while True:
                chunk = source.read(_READ_CHUNK_SIZE)
                if not chunk:
                    break
                spool.write(chunk)
                hasher.update(chunk)
                byte_size += len(chunk)

            if byte_size == 0:
                raise _validation_error("Asset content must not be empty.")

            digest = hasher.hexdigest()
            if expected_sha256 is not None and digest != expected_sha256:
                raise _hash_mismatch_error()

            candidate = AssetRecord(
                sha256=digest,
                first_registered_role=first_registered_role,
                media_type=media_type,
                byte_size=byte_size,
                width_px=width_px,
                height_px=height_px,
                storage_backend=self._store.backend_name,
                created_at=utc_now(),
                purged_at=None,
            )

            try:
                with self._factory.read() as scope:
                    pre_existing = scope.assets.get(digest)
            except StorageUnavailable:
                raise _database_error() from None

            if pre_existing is not None:
                _verify_existing_asset(pre_existing, candidate)

            spool.seek(0)
            try:
                self._store.put(cast(BinaryIO, spool), expected_sha256=digest)
            except BlobStoreUnavailable:
                raise _blob_store_unavailable_error() from None
            except BlobIntegrityError:
                logger.warning("asset integrity failure: sha256=%s", digest)
                raise _internal_error() from None
            except BlobHashMismatch:
                raise _hash_mismatch_error() from None
            except (EmptyBlob, InvalidBlobKey):
                raise _validation_error() from None

        try:
            with self._factory.write() as scope:
                existing = scope.assets.get(digest)
                if existing is not None:
                    verified = _verify_existing_asset(existing, candidate)
                    scope.commit()
                    return verified, False
                scope.assets.add(candidate)
                scope.commit()
                return candidate, True
        except UniquenessConflict:
            try:
                with self._factory.read() as scope:
                    raced = scope.assets.get(digest)
            except StorageUnavailable:
                raise _database_error() from None
            if raced is None:
                raise _internal_error() from None
            return _verify_existing_asset(raced, candidate), False
        except StorageUnavailable:
            raise _database_error() from None

    def open_image(self, sha256: str) -> AssetContent:
        return self._open(
            sha256,
            lambda media_type: media_type.startswith("image/") and len(media_type) > len("image/"),
        )

    def open_source_manifest(self, sha256: str) -> AssetContent:
        """Open a dataset-replay source manifest, registered as application/octet-stream.

        Callers must first authorize that ``sha256`` is the source manifest of a pair the
        principal may read; this reader never serves images or other media types.
        """
        return self._open(sha256, lambda media_type: media_type == SOURCE_MANIFEST_MEDIA_TYPE)

    def _open(self, sha256: str, accepts: Callable[[str], bool]) -> AssetContent:
        if not is_valid_sha256(sha256):
            raise _not_found_error()

        try:
            with self._factory.read() as scope:
                record = scope.assets.get(sha256)
        except StorageUnavailable:
            raise _database_error() from None

        if record is None or record.purged_at is not None or not accepts(record.media_type):
            raise _not_found_error()

        if record.storage_backend != self._store.backend_name:
            logger.warning("asset storage backend mismatch: sha256=%s", sha256)
            raise _internal_error()

        try:
            stream = self._store.open_verified(sha256)
        except (BlobNotFound, BlobIntegrityError):
            logger.warning("asset integrity failure: sha256=%s", sha256)
            raise _internal_error() from None
        except BlobStoreUnavailable:
            raise _blob_store_unavailable_error() from None
        except InvalidBlobKey:
            raise _not_found_error() from None

        return AssetContent(record=record, stream=stream)


__all__ = [
    "SOURCE_MANIFEST_MEDIA_TYPE",
    "AssetContent",
    "AssetError",
    "AssetService",
]
