"""BE-M2-02 Tier B: protected staff asset read route tests (GET /v1/assets/{sha256})."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import io
import os
from pathlib import Path
from typing import BinaryIO
from uuid import UUID

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from starlette.requests import ClientDisconnect

from app.config import Settings
from app.domain.capture_contract import StorageBackend
from app.domain.storage_contract import BlobStore, PutResult
from app.main import create_app
from app.models.capture import Asset
from app.models.identity import AuditEvent, User
from app.services.assets import AssetError, AssetService
from tests.capture_support import NOW, seed_users
from tests.test_capture_routes import SyntheticVerifier

pytest_plugins = ("tests.capture_support", "tests.test_capture_routes")


def _headers(role: str) -> dict[str, str]:
    return {} if role == "unauthenticated" else {"Authorization": f"Bearer {role}"}


def _assert_envelope(response, code: str) -> dict[str, object]:
    body = response.json()
    assert set(body) == {"error", "message", "request_id", "details"}
    assert body["error"] == code
    assert body["request_id"].startswith("req_")
    assert isinstance(body["details"], dict)
    return body


def _register_image(
    app,
    payload: bytes,
    *,
    media_type: str = "image/png",
    role: str = "rgb",
) -> str:
    service = AssetService(app.state.capture_uow_factory, app.state.blob_store)
    record, _ = service.register(
        io.BytesIO(payload),
        media_type=media_type,
        first_registered_role=role,
        width_px=32,
        height_px=32,
    )
    return record.sha256


class _TrackingStream(io.BytesIO):
    """BytesIO wrapper recording whether close() was invoked."""

    def __init__(self, data: bytes) -> None:
        super().__init__(data)
        self.was_closed = False

    def close(self) -> None:
        self.was_closed = True
        super().close()


class _SpyBlobStore:
    """BlobStore wrapper tracking open_verified calls, optionally tampering the stream."""

    def __init__(
        self,
        inner: BlobStore,
        *,
        tampered_bytes: bytes | None = None,
    ) -> None:
        self._inner = inner
        self._tampered_bytes = tampered_bytes
        self.opened_keys: list[str] = []
        self.streams: list[_TrackingStream] = []

    @property
    def backend_name(self) -> StorageBackend:
        return self._inner.backend_name

    def put(
        self,
        source: BinaryIO,
        *,
        expected_sha256: str | None = None,
    ) -> PutResult:
        return self._inner.put(source, expected_sha256=expected_sha256)

    def open_verified(self, sha256: str) -> BinaryIO:
        self.opened_keys.append(sha256)
        raw_stream = self._inner.open_verified(sha256)
        try:
            data = raw_stream.read()
        finally:
            raw_stream.close()
        if self._tampered_bytes is not None:
            data = self._tampered_bytes
        tracked = _TrackingStream(data)
        self.streams.append(tracked)
        return tracked

    def exists(self, sha256: str) -> bool:
        return self._inner.exists(sha256)

    def check_ready(self) -> bool:
        return self._inner.check_ready()


def test_auth_matrix_and_evaluator_identical_403(
    route_context,
    owner_engine: Engine,
) -> None:
    """AC1: unauthenticated 401; not_provisioned/inactive 403; evaluator identical 403 + audit."""
    client: TestClient = route_context["client"]
    app = route_context["app"]
    users: dict[str, UUID] = route_context["users"]

    payload = b"\x89PNG\r\n\x1a\nsynthetic-image-bytes"
    existing_sha = _register_image(app, payload)
    unknown_sha = "f" * 64
    malformed_sha = "not-a-valid-sha256-hash"

    unauth = client.get(f"/v1/assets/{existing_sha}", headers=_headers("unauthenticated"))
    assert unauth.status_code == 401
    _assert_envelope(unauth, "not_authenticated")

    unprov = client.get(f"/v1/assets/{existing_sha}", headers=_headers("not_provisioned"))
    assert unprov.status_code == 403
    _assert_envelope(unprov, "account_not_provisioned")

    inactive = client.get(f"/v1/assets/{existing_sha}", headers=_headers("inactive"))
    assert inactive.status_code == 403
    _assert_envelope(inactive, "account_inactive")

    fixed_req_id = "req_00000000000000000000000000000001"
    orig_uuid4 = os.urandom  # keep reference unused; patch uuid.uuid4 via monkeypatch-free context
    import app.main as main_mod

    real_uuid4 = main_mod.uuid.uuid4

    class _FixedUUID:
        hex = "00000000000000000000000000000001"

    del orig_uuid4
    main_mod.uuid.uuid4 = lambda: _FixedUUID()  # type: ignore[assignment,return-value]
    try:
        eval_existing = client.get(f"/v1/assets/{existing_sha}", headers=_headers("evaluator"))
        eval_unknown = client.get(f"/v1/assets/{unknown_sha}", headers=_headers("evaluator"))
        eval_malformed = client.get(f"/v1/assets/{malformed_sha}", headers=_headers("evaluator"))
    finally:
        main_mod.uuid.uuid4 = real_uuid4

    for resp in (eval_existing, eval_unknown, eval_malformed):
        assert resp.status_code == 403
        body = _assert_envelope(resp, "forbidden")
        assert body["request_id"] == fixed_req_id

    assert eval_existing.content == eval_unknown.content == eval_malformed.content
    assert payload not in eval_existing.content
    assert existing_sha.encode() not in eval_existing.content
    assert unknown_sha.encode() not in eval_unknown.content
    assert malformed_sha.encode() not in eval_malformed.content

    with owner_engine.connect() as conn:
        audit_rows = (
            conn.execute(
                select(AuditEvent.__table__).where(
                    AuditEvent.action == "authz.forbidden",
                    AuditEvent.actor_id == users["evaluator"],
                )
            )
            .mappings()
            .all()
        )
    assert len(audit_rows) == 3
    assert all(row["outcome"] == "denied" for row in audit_rows)


@pytest.mark.parametrize("role", ["admin", "researcher", "operator"])
def test_staff_roles_read_verified_bytes_and_headers(route_context, role: str) -> None:
    """AC2: admin, researcher, operator receive 200 with exact bytes and all T5 headers."""
    client: TestClient = route_context["client"]
    app = route_context["app"]

    payload = f"verified-image-for-{role}".encode()
    digest = _register_image(app, payload, media_type="image/jpeg")

    resp = client.get(f"/v1/assets/{digest}", headers=_headers(role))
    assert resp.status_code == 200
    assert resp.content == payload
    assert resp.headers["content-type"] == "image/jpeg"
    assert resp.headers["content-length"] == str(len(payload))
    assert resp.headers["etag"] == f'"{digest}"'
    assert resp.headers["cache-control"] == "private, no-store"
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["content-security-policy"] == "default-src 'none'; sandbox"


def test_admin_validation_and_not_found_cases(
    route_context,
    owner_engine: Engine,
) -> None:
    """AC3: malformed -> 422; unknown -> 404; purged -> 404; non-image -> 404."""
    client: TestClient = route_context["client"]
    app = route_context["app"]
    headers = _headers("admin")

    for bad_hash in ("a" * 63, "A" * 64, "g" * 64):
        resp = client.get(f"/v1/assets/{bad_hash}", headers=headers)
        assert resp.status_code == 422, bad_hash
        _assert_envelope(resp, "validation_error")

    unknown = client.get(f"/v1/assets/{'0' * 64}", headers=headers)
    assert unknown.status_code == 404
    _assert_envelope(unknown, "not_found")

    purged_bytes = b"purged-image-content"
    purged_sha = hashlib.sha256(purged_bytes).hexdigest()
    with owner_engine.begin() as conn:
        conn.execute(
            Asset.__table__.insert().values(
                sha256=purged_sha,
                first_registered_role="rgb",
                media_type="image/png",
                byte_size=len(purged_bytes),
                width_px=8,
                height_px=8,
                storage_backend="local_fs",
                created_at=NOW,
                purged_at=NOW,
            )
        )
    purged_resp = client.get(f"/v1/assets/{purged_sha}", headers=headers)
    assert purged_resp.status_code == 404
    _assert_envelope(purged_resp, "not_found")

    service = AssetService(app.state.capture_uow_factory, app.state.blob_store)
    manifest_rec, _ = service.register(
        io.BytesIO(b'{"manifest": true}'),
        media_type="application/json",
        first_registered_role="source_manifest",
    )
    non_image_resp = client.get(f"/v1/assets/{manifest_rec.sha256}", headers=headers)
    assert non_image_resp.status_code == 404
    _assert_envelope(non_image_resp, "not_found")


def test_blob_store_unavailable_returns_503_with_retry_after(route_context) -> None:
    """AC4: store root removed -> 503 blob_store_unavailable with Retry-After: 30."""
    client: TestClient = route_context["client"]
    app = route_context["app"]

    payload = b"image-before-root-moved"
    digest = _register_image(app, payload)

    blob_root: Path = app.state.settings.blob_root
    moved_root = blob_root.with_name(f"{blob_root.name}_moved")
    blob_root.rename(moved_root)
    try:
        resp = client.get(f"/v1/assets/{digest}", headers=_headers("admin"))
    finally:
        moved_root.rename(blob_root)

    assert resp.status_code == 503
    _assert_envelope(resp, "blob_store_unavailable")
    assert resp.headers["retry-after"] == "30"
    assert str(blob_root) not in resp.text


def test_corrupt_and_missing_blob_return_safe_500(route_context) -> None:
    """AC5: corrupt object and missing object -> 500 internal_error without hash, path, or bytes."""
    client: TestClient = route_context["client"]
    app = route_context["app"]
    blob_root: Path = app.state.settings.blob_root

    corrupt_payload = b"VALID_IMAGE_BYTES_TO_CORRUPT_12345"
    corrupt_sha = _register_image(app, corrupt_payload)
    corrupt_path = blob_root / "sha256" / corrupt_sha[0:2] / corrupt_sha[2:4] / corrupt_sha
    os.chmod(corrupt_path, 0o644)
    corrupt_path.write_bytes(b"TAMPERED_DISK_BYTES_12345678901234")
    os.chmod(corrupt_path, 0o444)

    corrupt_resp = client.get(f"/v1/assets/{corrupt_sha}", headers=_headers("admin"))
    assert corrupt_resp.status_code == 500
    _assert_envelope(corrupt_resp, "internal_error")
    assert corrupt_sha not in corrupt_resp.text
    assert str(blob_root) not in corrupt_resp.text
    assert corrupt_payload not in corrupt_resp.content
    assert b"TAMPERED_DISK_BYTES" not in corrupt_resp.content

    missing_payload = b"VALID_IMAGE_BYTES_TO_UNLINK_67890"
    missing_sha = _register_image(app, missing_payload)
    missing_path = blob_root / "sha256" / missing_sha[0:2] / missing_sha[2:4] / missing_sha
    os.chmod(missing_path.parent, 0o755)
    os.chmod(missing_path, 0o644)
    missing_path.unlink()

    missing_resp = client.get(f"/v1/assets/{missing_sha}", headers=_headers("admin"))
    assert missing_resp.status_code == 500
    _assert_envelope(missing_resp, "internal_error")
    assert missing_sha not in missing_resp.text
    assert str(blob_root) not in missing_resp.text
    assert missing_payload not in missing_resp.content


def test_df1_multichunk_tampering_truncates_or_aborts_and_closes_handle(
    owner_engine: Engine,
) -> None:
    """AC6 + AC8 (multi-chunk): >= 3 chunks tampered after open_verified never yields full 200."""
    users = seed_users(owner_engine)
    with owner_engine.connect() as conn:
        admin_sub = conn.execute(
            select(User.auth_user_id).where(User.id == users["admin"])
        ).scalar_one()

    settings = Settings(
        _env_file=None,
        env="test",
        database_url=owner_engine.url.render_as_string(hide_password=False),
        sole_admin_auth_user_id=admin_sub,
    )
    app = create_app(settings)
    app.state.token_verifier = SyntheticVerifier({"admin": admin_sub})

    # 200 KiB > 3 * 64 KiB chunks. Alter final byte so chunk 1 & 2 stream before verification fails.
    original = b"A" * (200 * 1024)
    digest = _register_image(app, original)
    tampered = original[:-1] + b"Z"

    spy = _SpyBlobStore(app.state.blob_store, tampered_bytes=tampered)
    app.state.blob_store = spy

    transport_error_raised = False
    short_body_received = False

    with TestClient(app, raise_server_exceptions=False) as client:
        with client.stream("GET", f"/v1/assets/{digest}", headers=_headers("admin")) as resp:
            assert resp.status_code == 200
            declared_len = int(resp.headers["content-length"])
            assert declared_len == len(original)
            try:
                received = b"".join(resp.iter_bytes())
            except (httpx.HTTPError, AssetError):
                transport_error_raised = True
            else:
                assert len(received) < declared_len, (
                    "Full Content-Length body must never be delivered on mid-stream hash failure"
                )
                short_body_received = True

    assert transport_error_raised ^ short_body_received
    assert len(spy.streams) == 1
    assert spy.streams[0].was_closed is True


def test_small_object_priming_returns_500_json_and_closes_handle(route_context) -> None:
    """AC7 + AC8 (200 and small-object failure): <= 64 KiB tampering yields 500 JSON and closes."""
    client: TestClient = route_context["client"]
    app = route_context["app"]
    base_store = app.state.blob_store

    # 1. Normal 200 closes stream handle.
    ok_bytes = b"small-verified-image-64k-or-less"
    ok_sha = _register_image(app, ok_bytes)
    ok_spy = _SpyBlobStore(base_store)
    app.state.blob_store = ok_spy

    ok_resp = client.get(f"/v1/assets/{ok_sha}", headers=_headers("admin"))
    assert ok_resp.status_code == 200
    assert ok_resp.content == ok_bytes
    assert len(ok_spy.streams) == 1
    assert ok_spy.streams[0].was_closed is True

    # 2. Tampered <= 64 KiB object (exact 64 KiB boundary) caught during priming -> 500 JSON.
    app.state.blob_store = base_store
    small_original = b"S" * (64 * 1024)
    small_sha = _register_image(app, small_original)
    small_tampered = small_original[:-1] + b"X"

    tampered_spy = _SpyBlobStore(base_store, tampered_bytes=small_tampered)
    app.state.blob_store = tampered_spy
    try:
        err_resp = client.get(f"/v1/assets/{small_sha}", headers=_headers("admin"))
    finally:
        app.state.blob_store = base_store

    assert err_resp.status_code == 500
    assert err_resp.headers["content-type"].startswith("application/json")
    _assert_envelope(err_resp, "internal_error")
    assert small_sha not in err_resp.text
    assert b"SSSS" not in err_resp.content
    assert len(tampered_spy.streams) == 1
    assert tampered_spy.streams[0].was_closed is True


def test_path_traversal_rejected_without_opening_store(route_context) -> None:
    """AC9: traversal paths return 4xx and never invoke open_verified."""
    client: TestClient = route_context["client"]
    app = route_context["app"]
    spy = _SpyBlobStore(app.state.blob_store)
    app.state.blob_store = spy

    for raw_path in (
        "/v1/assets/..%2F..%2Fetc%2Fpasswd",
        "/v1/assets/%2e%2e/x",
    ):
        resp = client.get(raw_path, headers=_headers("admin"))
        assert 400 <= resp.status_code < 500, (raw_path, resp.status_code)

    assert spy.opened_keys == []


def test_disallowed_methods_return_405(route_context) -> None:
    """AC10: POST, PUT, DELETE on /v1/assets/{valid} -> 405."""
    client: TestClient = route_context["client"]
    app = route_context["app"]
    digest = _register_image(app, b"method-check-image")

    for method in ("POST", "PUT", "DELETE"):
        resp = client.request(method, f"/v1/assets/{digest}", headers=_headers("admin"))
        assert resp.status_code == 405, method


def test_postgres_runtime_gv_api_asset_read(owner_engine: Engine) -> None:
    """AC11: PG runtime login gv_api registers and reads asset 200 with exact bytes."""
    if owner_engine.dialect.name != "postgresql":
        return
    users = seed_users(owner_engine)
    with owner_engine.connect() as conn:
        auth_subject = conn.execute(
            select(User.auth_user_id).where(User.id == users["admin"])
        ).scalar_one()
    runtime_url = owner_engine.url.set(
        username="gv_api",
        password="gv_api_local_only_not_for_prod",
    )
    settings = Settings(
        _env_file=None,
        env="test",
        database_url=runtime_url.render_as_string(hide_password=False),
        database_migration_url=owner_engine.url.render_as_string(hide_password=False),
        sole_admin_auth_user_id=auth_subject,
    )
    app = create_app(settings)
    app.state.token_verifier = SyntheticVerifier({"admin": auth_subject})

    payload = b"\x89PNG\r\n\x1a\npg-runtime-gv-api-bytes"
    with TestClient(app) as client:
        digest = _register_image(app, payload)
        resp = client.get(f"/v1/assets/{digest}", headers=_headers("admin"))
        assert resp.status_code == 200
        assert resp.content == payload
        assert resp.headers["etag"] == f'"{digest}"'
        assert resp.headers["content-length"] == str(len(payload))


def test_large_20mib_object_streaming(route_context) -> None:
    """AC12: 20 MiB object streams 200 with matching SHA-256."""
    client: TestClient = route_context["client"]
    app = route_context["app"]

    chunk = (b"GrainVision20MiBStreamBlock!" * 2400)[: 64 * 1024]
    payload = chunk * 320  # 320 * 64 KiB == 20 MiB
    assert len(payload) == 20 * 1024 * 1024
    expected_sha = hashlib.sha256(payload).hexdigest()

    digest = _register_image(app, payload)
    assert digest == expected_sha

    hasher = hashlib.sha256()
    total = 0
    with client.stream("GET", f"/v1/assets/{digest}", headers=_headers("admin")) as resp:
        assert resp.status_code == 200
        assert resp.headers["content-length"] == str(len(payload))
        for part in resp.iter_bytes():
            hasher.update(part)
            total += len(part)

    assert total == len(payload)
    assert hasher.hexdigest() == expected_sha


def test_openapi_asset_security_and_health_unsecured(route_context) -> None:
    """AC13: /v1/assets/{sha256} carries HTTPBearer security; /v1/health remains public."""
    app = route_context["app"]
    schema = app.openapi()

    assert schema["paths"]["/v1/health"]["get"].get("security") is None
    asset_op = schema["paths"]["/v1/assets/{sha256}"]["get"]
    assert asset_op["security"] == [{"HTTPBearer": []}]
    assert "image/*" in asset_op["responses"]["200"]["content"]


def test_unconfigured_service_resolves_after_auth_and_validation(route_context) -> None:
    """C1: order 401/403 -> 422 -> 503 even when blob_store and capture_uow_factory are missing."""
    client: TestClient = route_context["client"]
    app = route_context["app"]
    orig_store = app.state.blob_store
    orig_factory = app.state.capture_uow_factory
    app.state.blob_store = None
    app.state.capture_uow_factory = None
    try:
        unauth = client.get("/v1/assets/malformed-hash", headers=_headers("unauthenticated"))
        assert unauth.status_code == 401
        _assert_envelope(unauth, "not_authenticated")

        evaluator = client.get("/v1/assets/malformed-hash", headers=_headers("evaluator"))
        assert evaluator.status_code == 403
        _assert_envelope(evaluator, "forbidden")

        admin_malformed = client.get("/v1/assets/malformed-hash", headers=_headers("admin"))
        assert admin_malformed.status_code == 422
        _assert_envelope(admin_malformed, "validation_error")

        admin_valid = client.get(f"/v1/assets/{'a' * 64}", headers=_headers("admin"))
        assert admin_valid.status_code == 503
        _assert_envelope(admin_valid, "service_unavailable")
        assert admin_valid.headers["retry-after"] == "30"
    finally:
        app.state.blob_store = orig_store
        app.state.capture_uow_factory = orig_factory


def test_raw_asgi_disconnect_on_first_body_chunk_closes_handle(route_context) -> None:
    """C2: raw ASGI send raising OSError on first http.response.body still closes stream handle."""
    app = route_context["app"]
    base_store = app.state.blob_store

    payload = b"D" * (200 * 1024)
    digest = _register_image(app, payload)
    spy = _SpyBlobStore(base_store)
    app.state.blob_store = spy

    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.4"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": f"/v1/assets/{digest}",
        "raw_path": f"/v1/assets/{digest}".encode("ascii"),
        "query_string": b"",
        "root_path": "",
        "headers": [(b"authorization", b"Bearer admin")],
        "client": ("127.0.0.1", 50000),
        "server": ("testserver", 80),
    }

    request_delivered = False

    async def receive() -> dict[str, object]:
        nonlocal request_delivered
        if not request_delivered:
            request_delivered = True
            return {"type": "http.request", "body": b"", "more_body": False}
        return {"type": "http.disconnect"}

    sent_types: list[str] = []

    async def send(message: dict[str, object]) -> None:
        msg_type = str(message["type"])
        sent_types.append(msg_type)
        if msg_type == "http.response.body":
            raise OSError("simulated client socket disconnect on first body chunk")

    try:
        with contextlib.suppress(ClientDisconnect, OSError):
            asyncio.run(app(scope, receive, send))  # type: ignore[arg-type]
    finally:
        app.state.blob_store = base_store

    assert "http.response.start" in sent_types
    assert "http.response.body" in sent_types
    assert len(spy.streams) == 1
    assert spy.streams[0].was_closed is True
