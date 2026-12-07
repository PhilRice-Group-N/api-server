"""In-memory fake storage transport with fault injection and leak-detection markers."""

from __future__ import annotations

from collections import deque
from threading import Lock
from typing import BinaryIO

from app.storage.supabase import TransportNotFound, TransportUnavailable

FAKE_STORAGE_CREDENTIAL = "fake-storage-credential-not-real"
FAKE_STORAGE_URL = "https://fake-storage.example.invalid/storage/v1/object/grainvision-assets"


class FakeStorageTransport:
    """In-memory StorageTransport double that embeds fake secrets in its own errors."""

    def __init__(
        self,
        *,
        credential: str = FAKE_STORAGE_CREDENTIAL,
        endpoint_url: str = FAKE_STORAGE_URL,
        ready: bool = True,
    ) -> None:
        self.credential = credential
        self.endpoint_url = endpoint_url
        self._ready = ready
        self._lock = Lock()
        self._objects: dict[str, bytes] = {}
        self._faults: deque[BaseException] = deque()

    def __repr__(self) -> str:
        return (
            f"FakeStorageTransport(endpoint_url={self.endpoint_url!r}, "
            f"credential={self.credential!r})"
        )

    def enqueue_fault(self, exc: BaseException | None = None) -> None:
        """Queue an exception to be raised on the next transport operation."""
        if exc is None:
            exc = TransportUnavailable(
                f"upstream unavailable at {self.endpoint_url} (bearer {self.credential})"
            )
        with self._lock:
            self._faults.append(exc)

    def corrupt(self, key: str, data: bytes) -> None:
        """Overwrite stored bytes at key to simulate remote bit-rot or tampering."""
        with self._lock:
            self._objects[key] = bytes(data)

    def set_ready(self, ready: bool) -> None:
        with self._lock:
            self._ready = ready

    @property
    def keys(self) -> frozenset[str]:
        with self._lock:
            return frozenset(self._objects.keys())

    def _pop_fault(self) -> None:
        with self._lock:
            if self._faults:
                raise self._faults.popleft()

    def put_object(self, key: str, source: BinaryIO, size: int) -> bool:
        self._pop_fault()
        data = source.read()
        if len(data) != size:
            raise TransportUnavailable(
                f"content-length mismatch ({len(data)} != {size}) at {self.endpoint_url} "
                f"auth={self.credential}"
            )
        with self._lock:
            if key in self._objects:
                return False
            self._objects[key] = data
            return True

    def get_object(self, key: str, sink: BinaryIO) -> None:
        self._pop_fault()
        with self._lock:
            if key not in self._objects:
                raise TransportNotFound(
                    f"object {key} missing at {self.endpoint_url} auth={self.credential}"
                )
            data = self._objects[key]
        sink.write(data)

    def bucket_ready(self) -> bool:
        self._pop_fault()
        with self._lock:
            return self._ready


__all__ = [
    "FAKE_STORAGE_CREDENTIAL",
    "FAKE_STORAGE_URL",
    "FakeStorageTransport",
]
