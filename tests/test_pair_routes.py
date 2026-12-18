"""BE-M2-03: HTTP route contract, authz, multipart limits, traversal, and PG runtime tests."""

from __future__ import annotations

import hashlib
import io
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy import Engine, select

from app.config import Settings
from app.domain.capture_contract import StorageBackend
from app.domain.storage_contract import BlobNotFound, BlobStoreUnavailable, PutResult, object_key
from app.main import create_app
from app.models.capture import ImagePair
from app.models.identity import User
from app.repositories.capture import SqlImagePairRepository
from tests.capture_support import NOW, seed_device, seed_sample, seed_session, seed_users
from tests.test_capture_routes import SyntheticVerifier

pytest_plugins = ("tests.capture_support",)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_image_bytes(
    *,
    fmt: str = "PNG",
    mode: str = "RGB",
    size: tuple[int, int] = (28, 20),
    color: int | tuple[int, ...] = (60, 120, 180),
) -> bytes:
    buf = io.BytesIO()
    img = Image.new(mode, size, color=color)  # type: ignore[arg-type]
    img.save(buf, format=fmt)
    return buf.getvalue()


def _headers(role: str) -> dict[str, str]:
    return {} if role == "unauthenticated" else {"Authorization": f"Bearer {role}"}


def _assert_envelope(response, code: str) -> dict[str, object]:
    body = response.json()
    assert set(body) == {"error", "message", "request_id", "details"}
    assert body["error"] == code
    assert body["request_id"].startswith("req_")
    assert isinstance(body["details"], dict)
    return body


@pytest.fixture
def pair_route_context(owner_engine: Engine, tmp_path: Path):
    users = seed_users(owner_engine)
    other_operator_id = uuid4()
    with owner_engine.begin() as conn:
        conn.execute(
            User.__table__.insert().values(
                id=other_operator_id,
                auth_user_id=uuid4(),
                display_name="Other Operator",
                role="operator",
                is_active=True,
                creation_source="admin",
                bootstrap_slot=None,
                created_by_user_id=users["admin"],
                created_at=NOW,
                updated_at=NOW,
                deactivated_at=None,
                deactivated_by_user_id=None,
                version=1,
            )
        )
    users["other_operator"] = other_operator_id

    device_id = seed_device(owner_engine, users["admin"])
    sample_id = seed_sample(owner_engine, users["operator"])
    op_session = seed_session(
        owner_engine,
        sample_id,
        user_id=users["operator"],
        device_id=device_id,
        capture_source="pi5_conveyor_v2",
    )
    admin_replay_session = seed_session(
        owner_engine,
        sample_id,
        user_id=users["admin"],
        capture_source="dataset_replay",
    )

    with owner_engine.connect() as conn:
        auth_subjects = {
            role: conn.execute(select(User.auth_user_id).where(User.id == identifier)).scalar_one()
            for role, identifier in users.items()
        }
    auth_subjects["not_provisioned"] = uuid4()

    blob_root = tmp_path / "blobs"
    blob_root.mkdir()
    settings = Settings(
        _env_file=None,
        env="test",
        database_url=owner_engine.url.render_as_string(hide_password=False),
        blob_root=blob_root,
        sole_admin_auth_user_id=auth_subjects["admin"],
    )
    app = create_app(settings)
    app.state.token_verifier = SyntheticVerifier(auth_subjects)
    with TestClient(app) as client:
        yield {
            "client": client,
            "app": app,
            "engine": owner_engine,
            "blob_root": blob_root,
            "tmp_path": tmp_path,
            "users": users,
            "device": device_id,
            "sample": sample_id,
            "op_session": op_session,
            "replay_session": admin_replay_session,
        }


def test_ac1_ac3_ac4_valid_ingest_path_traversal_missing_nir_and_get(pair_route_context) -> None:
    client: TestClient = pair_route_context["client"]
    app = pair_route_context["app"]
    blob_root: Path = pair_route_context["blob_root"]
    tmp_path: Path = pair_route_context["tmp_path"]
    session_id = pair_route_context["op_session"]

    rgb_bytes = make_image_bytes(fmt="PNG", mode="RGB", size=(40, 24), color=(11, 22, 33))
    nir_bytes = make_image_bytes(fmt="PNG", mode="I;16", size=(40, 24), color=12345)
    rgb_sha = _sha256(rgb_bytes)
    nir_sha = _sha256(nir_bytes)

    captured_at = datetime(2026, 12, 8, 9, 30, tzinfo=UTC)
    metadata = {
        "frame_index": 0,
        "captured_at": captured_at.isoformat(),
        "pairing_method": "sequential_capture",
        "camera_telemetry": {"gain": 1.5, "shutter_us": 800},
        "rgb_sha256": rgb_sha,
        "nir_sha256": nir_sha,
    }

    # AC1 + AC3: filename ../../etc/passwd and dishonest client Content-Type are ignored
    resp = client.post(
        f"/v1/sessions/{session_id}/pairs",
        headers=_headers("operator"),
        files={
            "rgb": ("../../etc/passwd", rgb_bytes, "text/plain"),
            "nir": ("..\\..\\windows\\win.ini", nir_bytes, "application/pdf"),
        },
        data={"metadata": json.dumps(metadata)},
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert set(body) == {
        "image_pair_id",
        "session_id",
        "frame_index",
        "rgb_sha256",
        "nir_sha256",
        "width_px",
        "height_px",
        "pairing_method",
        "captured_at",
        "source_manifest_sha256",
        "qc_status",
        "qc_report",
        "ingested_via",
        "created_at",
    }
    assert body["session_id"] == str(session_id)
    assert body["frame_index"] == 0
    assert body["width_px"] == 40
    assert body["height_px"] == 24
    assert body["rgb_sha256"] == rgb_sha
    assert body["nir_sha256"] == nir_sha
    assert body["pairing_method"] == "sequential_capture"
    assert body["source_manifest_sha256"] is None
    assert body["qc_status"] == "flagged"
    assert body["qc_report"] == {
        "qc_engine": "fixture",
        "genuine": False,
        "causes": ["qc_not_evaluated"],
    }
    assert body["ingested_via"] == "api_upload"

    # Both assets readable via store & GET /v1/assets/{sha256}
    with app.state.blob_store.open_verified(rgb_sha) as s:
        assert s.read() == rgb_bytes
    with app.state.blob_store.open_verified(nir_sha) as s:
        assert s.read() == nir_bytes
    asset_resp = client.get(f"/v1/assets/{rgb_sha}", headers=_headers("operator"))
    assert asset_resp.status_code == 200
    assert asset_resp.content == rgb_bytes

    # AC3: stored files are content-addressed only and nothing written outside blob_root
    expected_files = {
        (blob_root / object_key(rgb_sha)).resolve(),
        (blob_root / object_key(nir_sha)).resolve(),
    }
    actual_blob_files = {p.resolve() for p in blob_root.rglob("*") if p.is_file()}
    assert actual_blob_files == expected_files
    outside = [
        p
        for p in tmp_path.rglob("*")
        if p.is_file()
        and not p.resolve().is_relative_to(blob_root.resolve())
        and p.suffix not in {".db", ".db-wal", ".db-shm"}
    ]
    assert outside == []

    # GET /v1/image-pairs/{id} returns identical body
    pair_id = body["image_pair_id"]
    fetched = client.get(f"/v1/image-pairs/{pair_id}", headers=_headers("operator"))
    assert fetched.status_code == 200
    assert fetched.json() == body

    # Unknown session and unknown pair -> 404 not_found
    unknown_sess = client.post(
        f"/v1/sessions/{uuid4()}/pairs",
        headers=_headers("operator"),
        files={"rgb": ("rgb.png", rgb_bytes, "image/png")},
        data={"metadata": json.dumps({"frame_index": 0, "pairing_method": "sequential_capture"})},
    )
    assert unknown_sess.status_code == 404
    _assert_envelope(unknown_sess, "not_found")

    unknown_pair = client.get(f"/v1/image-pairs/{uuid4()}", headers=_headers("admin"))
    assert unknown_pair.status_code == 404
    _assert_envelope(unknown_pair, "not_found")

    # AC4: Missing NIR -> 201 with nir_sha256=null, failed/nir_missing
    no_nir = client.post(
        f"/v1/sessions/{session_id}/pairs",
        headers=_headers("operator"),
        files={"rgb": ("rgb.png", rgb_bytes, "image/png")},
        data={"metadata": json.dumps({"frame_index": 1, "pairing_method": "manual_pairing"})},
    )
    assert no_nir.status_code == 201, no_nir.text
    no_nir_body = no_nir.json()
    assert no_nir_body["nir_sha256"] is None
    assert no_nir_body["qc_status"] == "failed"
    assert no_nir_body["qc_report"] == {
        "qc_engine": "fixture",
        "genuine": False,
        "causes": ["nir_missing"],
    }


def test_ac2_http_validation_media_types_limits_and_metadata_dto(pair_route_context) -> None:
    client: TestClient = pair_route_context["client"]
    app = pair_route_context["app"]
    session_id = pair_route_context["op_session"]

    valid_rgb = make_image_bytes(fmt="PNG", mode="RGB", size=(20, 20))
    meta = json.dumps({"frame_index": 0, "pairing_method": "sequential_capture"})

    # Text bytes named x.png -> 415 unsupported_media_type
    r_text = client.post(
        f"/v1/sessions/{session_id}/pairs",
        headers=_headers("operator"),
        files={"rgb": ("x.png", b"hello world text", "image/png")},
        data={"metadata": meta},
    )
    assert r_text.status_code == 415
    _assert_envelope(r_text, "unsupported_media_type")

    # JPEG in non-replay session -> 415 unsupported_media_type
    jpeg_bytes = make_image_bytes(fmt="JPEG", mode="RGB", size=(20, 20))
    r_jpeg = client.post(
        f"/v1/sessions/{session_id}/pairs",
        headers=_headers("operator"),
        files={"rgb": ("x.jpg", jpeg_bytes, "image/jpeg")},
        data={"metadata": meta},
    )
    assert r_jpeg.status_code == 415
    _assert_envelope(r_jpeg, "unsupported_media_type")

    # Truncated PNG -> 400 unreadable_image
    r_trunc = client.post(
        f"/v1/sessions/{session_id}/pairs",
        headers=_headers("operator"),
        files={"rgb": ("x.png", valid_rgb[:-15], "image/png")},
        data={"metadata": meta},
    )
    assert r_trunc.status_code == 400
    _assert_envelope(r_trunc, "unreadable_image")

    # Over-bytes (small limit in settings) -> 413 payload_too_large
    orig_bytes = app.state.settings.max_upload_bytes
    orig_pixels = app.state.settings.max_image_pixels
    try:
        app.state.settings.max_upload_bytes = len(valid_rgb) - 1
        r_big = client.post(
            f"/v1/sessions/{session_id}/pairs",
            headers=_headers("operator"),
            files={"rgb": ("x.png", valid_rgb, "image/png")},
            data={"metadata": meta},
        )
        assert r_big.status_code == 413
        _assert_envelope(r_big, "payload_too_large")
    finally:
        app.state.settings.max_upload_bytes = orig_bytes

    # Over-pixels -> 413 payload_too_large
    try:
        app.state.settings.max_image_pixels = 100
        r_px = client.post(
            f"/v1/sessions/{session_id}/pairs",
            headers=_headers("operator"),
            files={"rgb": ("x.png", valid_rgb, "image/png")},
            data={"metadata": meta},
        )
        assert r_px.status_code == 413
        _assert_envelope(r_px, "payload_too_large")
    finally:
        app.state.settings.max_image_pixels = orig_pixels

    # Dimension mismatch -> 422 pair_dimension_mismatch
    bad_nir = make_image_bytes(fmt="PNG", mode="L", size=(20, 18), color=50)
    r_dim = client.post(
        f"/v1/sessions/{session_id}/pairs",
        headers=_headers("operator"),
        files={
            "rgb": ("rgb.png", valid_rgb, "image/png"),
            "nir": ("nir.png", bad_nir, "image/png"),
        },
        data={"metadata": meta},
    )
    assert r_dim.status_code == 422
    _assert_envelope(r_dim, "pair_dimension_mismatch")

    # Checksum mismatch -> 422 asset_hash_mismatch
    r_hash = client.post(
        f"/v1/sessions/{session_id}/pairs",
        headers=_headers("operator"),
        files={"rgb": ("rgb.png", valid_rgb, "image/png")},
        data={
            "metadata": json.dumps(
                {
                    "frame_index": 0,
                    "pairing_method": "sequential_capture",
                    "rgb_sha256": "e" * 64,
                }
            )
        },
    )
    assert r_hash.status_code == 422
    _assert_envelope(r_hash, "asset_hash_mismatch")

    # Strict metadata DTO: extra="forbid", strict int, camera_telemetry <= 16 KiB
    for bad_meta in (
        '{"frame_index": "0", "pairing_method": "sequential_capture"}',
        '{"frame_index": 0, "pairing_method": "sequential_capture", "unknown": 1}',
        json.dumps(
            {
                "frame_index": 0,
                "pairing_method": "sequential_capture",
                "camera_telemetry": {"blob": "x" * 17000},
            }
        ),
    ):
        r_meta = client.post(
            f"/v1/sessions/{session_id}/pairs",
            headers=_headers("operator"),
            files={"rgb": ("rgb.png", valid_rgb, "image/png")},
            data={"metadata": bad_meta},
        )
        assert r_meta.status_code == 422
        _assert_envelope(r_meta, "validation_error")


def test_ac5_ac6_ac7_ac8_replay_faults_roles_and_dataset_replay_http(
    pair_route_context,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client: TestClient = pair_route_context["client"]
    app = pair_route_context["app"]
    engine: Engine = pair_route_context["engine"]
    op_session = pair_route_context["op_session"]
    replay_session = pair_route_context["replay_session"]

    rgb_a = make_image_bytes(fmt="PNG", mode="RGB", size=(18, 18), color=(30, 40, 50))
    rgb_b = make_image_bytes(fmt="PNG", mode="RGB", size=(18, 18), color=(90, 10, 20))
    nir_a = make_image_bytes(fmt="PNG", mode="L", size=(18, 18), color=140)
    meta_f0 = json.dumps({"frame_index": 0, "pairing_method": "sequential_capture"})

    # AC7: Unauthenticated -> 401; Evaluator -> 403; Other operator on operator's session -> 403
    r_unauth = client.post(
        f"/v1/sessions/{op_session}/pairs",
        headers=_headers("unauthenticated"),
        files={"rgb": ("rgb.png", rgb_a, "image/png")},
        data={"metadata": meta_f0},
    )
    assert r_unauth.status_code == 401
    _assert_envelope(r_unauth, "not_authenticated")

    r_eval = client.post(
        f"/v1/sessions/{op_session}/pairs",
        headers=_headers("evaluator"),
        files={"rgb": ("rgb.png", rgb_a, "image/png")},
        data={"metadata": meta_f0},
    )
    assert r_eval.status_code == 403
    _assert_envelope(r_eval, "forbidden")

    r_other_op = client.post(
        f"/v1/sessions/{op_session}/pairs",
        headers=_headers("other_operator"),
        files={"rgb": ("rgb.png", rgb_a, "image/png")},
        data={"metadata": meta_f0},
    )
    assert r_other_op.status_code == 403
    _assert_envelope(r_other_op, "forbidden")

    # AC6: Fault injected in blob store write -> 503 and no pair row
    real_store = app.state.blob_store

    class _FailingStore:
        @property
        def backend_name(self) -> StorageBackend:
            return real_store.backend_name

        def put(self, source: BinaryIO, *, expected_sha256: str | None = None) -> PutResult:
            raise BlobStoreUnavailable()

        def open_verified(self, sha256: str) -> BinaryIO:
            return real_store.open_verified(sha256)

        def check_ready(self) -> bool:
            return False

    app.state.blob_store = _FailingStore()
    try:
        r_blob_fail = client.post(
            f"/v1/sessions/{op_session}/pairs",
            headers=_headers("operator"),
            files={"rgb": ("rgb.png", rgb_a, "image/png"), "nir": ("nir.png", nir_a, "image/png")},
            data={"metadata": meta_f0},
        )
        assert r_blob_fail.status_code == 503
        _assert_envelope(r_blob_fail, "blob_store_unavailable")
    finally:
        app.state.blob_store = real_store

    with engine.connect() as conn:
        assert conn.execute(select(ImagePair.__table__)).all() == []

    # AC6: Fault injected in pair insert -> 500 and no pair row; retry returns 201
    orig_add = SqlImagePairRepository.add
    armed = {"fail": True}

    def _fail_once(self_repo: SqlImagePairRepository, record) -> None:
        if armed["fail"]:
            armed["fail"] = False
            raise RuntimeError("injected pair db insert boom")
        orig_add(self_repo, record)

    monkeypatch.setattr(SqlImagePairRepository, "add", _fail_once)
    no_raise_client = TestClient(app, raise_server_exceptions=False)
    r_db_fail = no_raise_client.post(
        f"/v1/sessions/{op_session}/pairs",
        headers=_headers("operator"),
        files={"rgb": ("rgb.png", rgb_a, "image/png"), "nir": ("nir.png", nir_a, "image/png")},
        data={"metadata": meta_f0},
    )
    assert r_db_fail.status_code == 500
    _assert_envelope(r_db_fail, "internal_error")
    with engine.connect() as conn:
        assert conn.execute(select(ImagePair.__table__)).all() == []

    # Retry succeeds with 201
    r_created = client.post(
        f"/v1/sessions/{op_session}/pairs",
        headers=_headers("operator"),
        files={"rgb": ("rgb.png", rgb_a, "image/png"), "nir": ("nir.png", nir_a, "image/png")},
        data={"metadata": meta_f0},
    )
    assert r_created.status_code == 201, r_created.text
    created_body = r_created.json()
    pair_id = created_body["image_pair_id"]

    # AC7: GET on someone else's session by other_operator -> 403; evaluator -> 403; unauth -> 401
    assert (
        client.get(f"/v1/image-pairs/{pair_id}", headers=_headers("other_operator")).status_code
        == 403
    )
    assert (
        client.get(f"/v1/image-pairs/{pair_id}", headers=_headers("evaluator")).status_code == 403
    )
    assert (
        client.get(f"/v1/image-pairs/{pair_id}", headers=_headers("unauthenticated")).status_code
        == 401
    )
    # Admin and researcher can read any session's pair
    assert client.get(f"/v1/image-pairs/{pair_id}", headers=_headers("admin")).status_code == 200
    assert (
        client.get(f"/v1/image-pairs/{pair_id}", headers=_headers("researcher")).status_code == 200
    )

    # AC5: Identical replay -> 200 with same id
    r_replay = client.post(
        f"/v1/sessions/{op_session}/pairs",
        headers=_headers("operator"),
        files={"rgb": ("rgb.png", rgb_a, "image/png"), "nir": ("nir.png", nir_a, "image/png")},
        data={"metadata": meta_f0},
    )
    assert r_replay.status_code == 200
    assert r_replay.json()["image_pair_id"] == pair_id

    # AC5: Changed bytes on same frame -> 409 immutable_record; original row and blobs unchanged
    r_conflict = client.post(
        f"/v1/sessions/{op_session}/pairs",
        headers=_headers("operator"),
        files={"rgb": ("rgb.png", rgb_b, "image/png"), "nir": ("nir.png", nir_a, "image/png")},
        data={"metadata": meta_f0},
    )
    assert r_conflict.status_code == 409
    _assert_envelope(r_conflict, "immutable_record")
    with pytest.raises(BlobNotFound):
        real_store.open_verified(_sha256(rgb_b))
    assert (
        client.get(f"/v1/image-pairs/{pair_id}", headers=_headers("operator")).json()
        == created_body
    )

    # AC5: Same hashes on same frame by another authorized caller (admin) -> 403
    r_other_caller = client.post(
        f"/v1/sessions/{op_session}/pairs",
        headers=_headers("admin"),
        files={"rgb": ("rgb.png", rgb_a, "image/png"), "nir": ("nir.png", nir_a, "image/png")},
        data={"metadata": meta_f0},
    )
    assert r_other_caller.status_code == 403
    _assert_envelope(r_other_caller, "forbidden")

    # AC8: Manifest on non-replay session -> 422
    manifest_bytes = b'{"manifest_version":1,"pairs":1}\n'
    manifest_sha = _sha256(manifest_bytes)
    r_unexpected_manifest = client.post(
        f"/v1/sessions/{op_session}/pairs",
        headers=_headers("operator"),
        files={
            "rgb": ("rgb.png", rgb_a, "image/png"),
            "manifest": ("manifest.json", manifest_bytes, "application/json"),
        },
        data={
            "metadata": json.dumps(
                {
                    "frame_index": 2,
                    "pairing_method": "sequential_capture",
                    "source_manifest_sha256": manifest_sha,
                }
            )
        },
    )
    assert r_unexpected_manifest.status_code == 422
    _assert_envelope(r_unexpected_manifest, "validation_error")

    # AC8: Replay session without manifest -> 422
    r_missing_manifest = client.post(
        f"/v1/sessions/{replay_session}/pairs",
        headers=_headers("admin"),
        files={"rgb": ("rgb.png", rgb_a, "image/png")},
        data={
            "metadata": json.dumps(
                {
                    "frame_index": 0,
                    "pairing_method": "archival_timestamp_match",
                    "source_manifest_sha256": manifest_sha,
                }
            )
        },
    )
    assert r_missing_manifest.status_code == 422
    _assert_envelope(r_missing_manifest, "validation_error")

    # AC8: Manifest hash != source_manifest_sha256 -> 422
    r_bad_manifest_sha = client.post(
        f"/v1/sessions/{replay_session}/pairs",
        headers=_headers("admin"),
        files={
            "rgb": ("rgb.png", rgb_a, "image/png"),
            "manifest": ("manifest.json", manifest_bytes, "application/json"),
        },
        data={
            "metadata": json.dumps(
                {
                    "frame_index": 0,
                    "pairing_method": "archival_timestamp_match",
                    "source_manifest_sha256": "1" * 64,
                }
            )
        },
    )
    assert r_bad_manifest_sha.status_code == 422
    _assert_envelope(r_bad_manifest_sha, "validation_error")

    # AC8: JPEG in dataset_replay with matching manifest -> 201 with lossy_archival_jpeg
    jpeg_rgb = make_image_bytes(fmt="JPEG", mode="RGB", size=(18, 18), color=(50, 60, 70))
    r_jpeg_replay = client.post(
        f"/v1/sessions/{replay_session}/pairs",
        headers=_headers("admin"),
        files={
            "rgb": ("rgb.jpg", jpeg_rgb, "image/jpeg"),
            "nir": ("nir.png", nir_a, "image/png"),
            "manifest": ("manifest.json", manifest_bytes, "application/octet-stream"),
        },
        data={
            "metadata": json.dumps(
                {
                    "frame_index": 0,
                    "pairing_method": "archival_timestamp_match",
                    "source_manifest_sha256": manifest_sha,
                }
            )
        },
    )
    assert r_jpeg_replay.status_code == 201, r_jpeg_replay.text
    replay_body = r_jpeg_replay.json()
    assert replay_body["source_manifest_sha256"] == manifest_sha
    assert replay_body["qc_status"] == "flagged"
    assert replay_body["qc_report"] == {
        "qc_engine": "fixture",
        "genuine": False,
        "causes": ["qc_not_evaluated", "lossy_archival_jpeg"],
    }


def test_postgres_gv_api_runtime_role_ingest_replay_and_get(
    owner_engine: Engine,
    tmp_path: Path,
) -> None:
    if owner_engine.dialect.name != "postgresql":
        return

    users = seed_users(owner_engine)
    sample_id = seed_sample(owner_engine, users["operator"])
    device_id = seed_device(owner_engine, users["admin"])
    session_id = seed_session(
        owner_engine,
        sample_id,
        user_id=users["operator"],
        device_id=device_id,
        capture_source="pi5_conveyor_v2",
    )
    with owner_engine.connect() as conn:
        op_subject = conn.execute(
            select(User.auth_user_id).where(User.id == users["operator"])
        ).scalar_one()

    runtime_url = owner_engine.url.set(username="gv_api", password="gv_api_local_only_not_for_prod")
    pg_blob_root = tmp_path / "pg_blobs"
    pg_blob_root.mkdir()
    settings = Settings(
        _env_file=None,
        env="test",
        database_url=runtime_url.render_as_string(hide_password=False),
        database_migration_url=owner_engine.url.render_as_string(hide_password=False),
        blob_root=pg_blob_root,
    )
    app = create_app(settings)
    app.state.token_verifier = SyntheticVerifier({"operator": op_subject})

    rgb_bytes = make_image_bytes(fmt="PNG", mode="RGB", size=(24, 24), color=(15, 25, 35))
    nir_bytes = make_image_bytes(fmt="PNG", mode="I;16", size=(24, 24), color=2048)
    meta = json.dumps({"frame_index": 0, "pairing_method": "sequential_capture"})

    with TestClient(app) as client:
        first = client.post(
            f"/v1/sessions/{session_id}/pairs",
            headers=_headers("operator"),
            files={
                "rgb": ("rgb.png", rgb_bytes, "image/png"),
                "nir": ("nir.png", nir_bytes, "image/png"),
            },
            data={"metadata": meta},
        )
        assert first.status_code == 201, first.text
        replay = client.post(
            f"/v1/sessions/{session_id}/pairs",
            headers=_headers("operator"),
            files={
                "rgb": ("rgb.png", rgb_bytes, "image/png"),
                "nir": ("nir.png", nir_bytes, "image/png"),
            },
            data={"metadata": meta},
        )
        assert replay.status_code == 200, replay.text
        assert replay.json()["image_pair_id"] == first.json()["image_pair_id"]

        fetched = client.get(
            f"/v1/image-pairs/{first.json()['image_pair_id']}",
            headers=_headers("operator"),
        )
        assert fetched.status_code == 200, fetched.text
        assert fetched.json() == first.json()
