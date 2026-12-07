"""Content-addressed blob storage domain contract and typed errors."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import BinaryIO, ClassVar, Final, Protocol

from app.domain.capture_contract import StorageBackend

_SHA256_PATTERN: Final[re.Pattern[str]] = re.compile(r"\A[0-9a-f]{64}\Z")


class BlobStoreError(Exception):
    """Base error for content-addressed blob storage operations."""

    MESSAGE: ClassVar[str] = "blob store error"

    def __init__(self) -> None:
        super().__init__(self.MESSAGE)


class InvalidBlobKey(BlobStoreError):
    """Raised when a candidate SHA-256 digest is not 64 lowercase hex chars."""

    MESSAGE: ClassVar[str] = "invalid blob key"


class EmptyBlob(BlobStoreError):
    """Raised when attempting to store zero bytes."""

    MESSAGE: ClassVar[str] = "blob content must not be empty"


class BlobHashMismatch(BlobStoreError):
    """Raised when streamed bytes do not match expected_sha256."""

    MESSAGE: ClassVar[str] = "blob digest does not match expected sha256"


class BlobNotFound(BlobStoreError):
    """Raised when no object exists at the requested content address."""

    MESSAGE: ClassVar[str] = "blob not found"


class BlobIntegrityError(BlobStoreError):
    """Raised when stored content or directory structure fails integrity checks."""

    MESSAGE: ClassVar[str] = "blob integrity verification failed"


class BlobStoreUnavailable(BlobStoreError):
    """Raised when the backing blob store is unreachable or non-operational."""

    MESSAGE: ClassVar[str] = "blob store is unavailable"


def is_valid_sha256(sha256: str) -> bool:
    """Return True iff sha256 is a canonical 64-character lowercase hex digest."""
    return isinstance(sha256, str) and _SHA256_PATTERN.fullmatch(sha256) is not None


def object_key(sha256: str) -> str:
    """Return canonical content-addressed key ``sha256/<ab>/<cd>/<sha256>``."""
    if not is_valid_sha256(sha256):
        raise InvalidBlobKey()
    return f"sha256/{sha256[0:2]}/{sha256[2:4]}/{sha256}"


@dataclass(frozen=True, slots=True)
class PutResult:
    """Outcome of storing verified bytes at their content address."""

    sha256: str
    byte_size: int
    created: bool


class BlobStore(Protocol):
    """Port for content-addressed immutable blob storage."""

    @property
    def backend_name(self) -> StorageBackend: ...

    def put(
        self,
        source: BinaryIO,
        *,
        expected_sha256: str | None = None,
    ) -> PutResult: ...

    def open_verified(self, sha256: str) -> BinaryIO: ...

    def check_ready(self) -> bool: ...


__all__ = [
    "BlobHashMismatch",
    "BlobIntegrityError",
    "BlobNotFound",
    "BlobStore",
    "BlobStoreError",
    "BlobStoreUnavailable",
    "EmptyBlob",
    "InvalidBlobKey",
    "PutResult",
    "is_valid_sha256",
    "object_key",
]
