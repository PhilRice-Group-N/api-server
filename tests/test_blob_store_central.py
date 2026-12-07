"""Unit tests for SupabaseBlobStore using FakeStorageTransport only."""

from __future__ import annotations

import hashlib
import io

import pytest

from app.domain.storage_contract import (
    BlobHashMismatch,
    BlobIntegrityError,
    BlobNotFound,
    BlobStoreError,
    BlobStoreUnavailable,
    EmptyBlob,
    InvalidBlobKey,
    object_key,
)
from app.storage.supabase import SupabaseBlobStore
from tests.fakes.storage import (
    FAKE_STORAGE_CREDENTIAL,
    FAKE_STORAGE_URL,
    FakeStorageTransport,
)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _assert_no_secret_leak(obj: object) -> None:
    for rendered in (str(obj), repr(obj)):
        assert FAKE_STORAGE_CREDENTIAL not in rendered
        assert FAKE_STORAGE_URL not in rendered
        assert "example.invalid" not in rendered


def test_central_put_get_round_trip_and_existing_convergence() -> None:
    transport = FakeStorageTransport()
    store = SupabaseBlobStore(transport)

    assert store.backend_name == "supabase_storage"
    _assert_no_secret_leak(store)

    payload = b"central-rice-pair-capture-" * 4096
    digest = _sha256(payload)
    key = object_key(digest)

    first = store.put(io.BytesIO(payload), expected_sha256=digest)
    assert first.sha256 == digest
    assert first.byte_size == len(payload)
    assert first.created is True
    assert transport.keys == frozenset({key})

    second = store.put(io.BytesIO(payload))
    assert second.sha256 == digest
    assert second.byte_size == len(payload)
    assert second.created is False

    with store.open_verified(digest) as stream:
        assert stream.tell() == 0
        assert stream.read() == payload


def test_central_spills_past_8mib_spool_threshold() -> None:
    transport = FakeStorageTransport()
    store = SupabaseBlobStore(transport)
    payload = b"x" * (9 * 1024 * 1024)
    digest = _sha256(payload)

    res = store.put(io.BytesIO(payload), expected_sha256=digest)
    assert res.created is True
    assert res.byte_size == len(payload)

    with store.open_verified(digest) as stream:
        assert stream.read() == payload


def test_central_validation_empty_and_hash_mismatch_do_not_upload() -> None:
    transport = FakeStorageTransport()
    store = SupabaseBlobStore(transport)

    with pytest.raises(InvalidBlobKey) as bad_key_exc:
        store.put(io.BytesIO(b"abc"), expected_sha256="not-a-sha256")
    _assert_no_secret_leak(bad_key_exc.value)

    with pytest.raises(InvalidBlobKey) as bad_read_exc:
        store.open_verified("../etc/passwd")
    _assert_no_secret_leak(bad_read_exc.value)

    with pytest.raises(EmptyBlob) as empty_exc:
        store.put(io.BytesIO(b""))
    _assert_no_secret_leak(empty_exc.value)

    with pytest.raises(BlobHashMismatch) as mismatch_exc:
        store.put(io.BytesIO(b"abc"), expected_sha256="0" * 64)
    _assert_no_secret_leak(mismatch_exc.value)

    assert transport.keys == frozenset()


def test_central_corrupt_remote_raises_integrity_error_on_read_and_converge() -> None:
    transport = FakeStorageTransport()
    store = SupabaseBlobStore(transport)

    payload = b"original-valid-object"
    digest = _sha256(payload)
    key = object_key(digest)

    store.put(io.BytesIO(payload))
    transport.corrupt(key, b"corrupted-remote-bytes")

    with pytest.raises(BlobIntegrityError) as read_exc:
        store.open_verified(digest)
    _assert_no_secret_leak(read_exc.value)
    assert read_exc.value.__cause__ is None

    with pytest.raises(BlobIntegrityError) as put_exc:
        store.put(io.BytesIO(payload))
    _assert_no_secret_leak(put_exc.value)


def test_central_missing_unavailable_and_readiness_faults_never_leak_secrets() -> None:
    transport = FakeStorageTransport()
    store = SupabaseBlobStore(transport)
    digest = _sha256(b"missing-object")

    with pytest.raises(BlobNotFound) as missing_exc:
        store.open_verified(digest)
    _assert_no_secret_leak(missing_exc.value)
    assert missing_exc.value.__cause__ is None

    transport.enqueue_fault()
    with pytest.raises(BlobStoreUnavailable) as put_unavail_exc:
        store.put(io.BytesIO(b"unavailable-on-put"))
    _assert_no_secret_leak(put_unavail_exc.value)
    assert put_unavail_exc.value.__cause__ is None

    transport.enqueue_fault()
    with pytest.raises(BlobStoreUnavailable) as get_unavail_exc:
        store.open_verified(digest)
    _assert_no_secret_leak(get_unavail_exc.value)
    assert get_unavail_exc.value.__cause__ is None

    assert store.check_ready() is True
    transport.set_ready(False)
    assert store.check_ready() is False
    transport.set_ready(True)

    transport.enqueue_fault()
    assert store.check_ready() is False

    transport.enqueue_fault(RuntimeError(f"boom {FAKE_STORAGE_CREDENTIAL} {FAKE_STORAGE_URL}"))
    assert store.check_ready() is False

    for err in (
        missing_exc.value,
        put_unavail_exc.value,
        get_unavail_exc.value,
    ):
        assert isinstance(err, BlobStoreError)
        _assert_no_secret_leak(err)
