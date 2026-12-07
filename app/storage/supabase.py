"""Private central object-storage adapter behind BlobStore (transport-injected)."""

from __future__ import annotations

import hashlib
import tempfile
from typing import BinaryIO, Final, Protocol, cast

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
    object_key,
)

_CHUNK_SIZE: Final[int] = 1024 * 1024
_SPOOL_MAX_BYTES: Final[int] = 8 * 1024 * 1024


class TransportUnavailable(Exception):
    """Raised by a StorageTransport when remote object storage fails or is unreachable."""


class TransportNotFound(Exception):
    """Raised by a StorageTransport when the requested remote object key does not exist."""


class StorageTransport(Protocol):
    """Minimal transport port for private central object storage."""

    def put_object(self, key: str, source: BinaryIO, size: int) -> bool:
        """Publish an object at ``key`` without overwriting existing content.

        Contract:
        - Must never overwrite an existing key.
        - Returns ``True`` only if this call created the object.
        - Returns ``False`` only if the object already existed.
        - Raises ``TransportUnavailable`` on any other outcome, including an uncertain one.
        """
        ...

    def get_object(self, key: str, sink: BinaryIO) -> None: ...

    def bucket_ready(self) -> bool: ...


class SupabaseBlobStore:
    """Content-addressed blob store backed by an injected StorageTransport."""

    def __init__(self, transport: StorageTransport) -> None:
        self._transport = transport

    def __repr__(self) -> str:
        return "SupabaseBlobStore()"

    @property
    def backend_name(self) -> StorageBackend:
        return "supabase_storage"

    def put(
        self,
        source: BinaryIO,
        *,
        expected_sha256: str | None = None,
    ) -> PutResult:
        if expected_sha256 is not None and not is_valid_sha256(expected_sha256):
            raise InvalidBlobKey()

        with tempfile.SpooledTemporaryFile(max_size=_SPOOL_MAX_BYTES, mode="w+b") as spool:
            hasher = hashlib.sha256()
            byte_size = 0
            while True:
                chunk = source.read(_CHUNK_SIZE)
                if not chunk:
                    break
                spool.write(chunk)
                hasher.update(chunk)
                byte_size += len(chunk)

            if byte_size == 0:
                raise EmptyBlob()

            digest = hasher.hexdigest()
            if expected_sha256 is not None and digest != expected_sha256:
                raise BlobHashMismatch()

            key = object_key(digest)
            spool.seek(0)
            try:
                created = self._transport.put_object(key, cast(BinaryIO, spool), byte_size)
            except TransportUnavailable:
                raise BlobStoreUnavailable() from None
            except OSError:
                raise BlobStoreUnavailable() from None

        if not created:
            try:
                verified = self.open_verified(digest)
            except BlobNotFound:
                raise BlobStoreUnavailable() from None
            verified.close()

        return PutResult(sha256=digest, byte_size=byte_size, created=created)

    def open_verified(self, sha256: str) -> BinaryIO:
        key = object_key(sha256)
        spool = tempfile.SpooledTemporaryFile(max_size=_SPOOL_MAX_BYTES, mode="w+b")
        try:
            try:
                self._transport.get_object(key, cast(BinaryIO, spool))
            except TransportNotFound:
                raise BlobNotFound() from None
            except TransportUnavailable:
                raise BlobStoreUnavailable() from None
            except OSError:
                raise BlobStoreUnavailable() from None

            spool.seek(0)
            hasher = hashlib.sha256()
            byte_size = 0
            while True:
                chunk = spool.read(_CHUNK_SIZE)
                if not chunk:
                    break
                hasher.update(chunk)
                byte_size += len(chunk)

            if byte_size == 0 or hasher.hexdigest() != sha256:
                raise BlobIntegrityError()

            spool.seek(0)
            return cast(BinaryIO, spool)
        except BlobStoreError:
            spool.close()
            raise
        except Exception:
            spool.close()
            raise

    def check_ready(self) -> bool:
        try:
            return bool(self._transport.bucket_ready())
        except Exception:
            return False


__all__ = [
    "StorageTransport",
    "SupabaseBlobStore",
    "TransportNotFound",
    "TransportUnavailable",
]
