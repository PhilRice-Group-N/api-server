"""BE-M2-03: dual-engine service, image probe, and Capture QC port tests."""

from __future__ import annotations

import hashlib
import io
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO
from uuid import UUID, uuid4

import pytest
from PIL import Image
from sqlalchemy import Engine, select

from app.core_adapter import FixtureCaptureQc, QcResult
from app.db.capture import CaptureUnitOfWorkFactory
from app.domain.capture_contract import StorageBackend, UniquenessConflict
from app.domain.identity_contract import Principal
from app.domain.storage_contract import BlobNotFound, BlobStore, BlobStoreUnavailable, PutResult
from app.models.capture import CaptureSession, ImagePair
from app.schemas.capture import PairMetadataIn
from app.services.assets import AssetService
from app.services.image_probe import ProbeResult
from app.services.pair_ingest import PairIngestError, PairIngestService
from app.storage.local_fs import LocalFsBlobStore
from tests.capture_support import NOW, seed_device, seed_sample, seed_session, seed_users

pytest_plugins = ("tests.capture_support",)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_image_bytes(
    *,
    fmt: str = "PNG",
    mode: str = "RGB",
    size: tuple[int, int] = (24, 16),
    color: int | tuple[int, ...] = (120, 80, 40),
) -> bytes:
    buf = io.BytesIO()
    img = Image.new(mode, size, color=color)  # type: ignore[arg-type]
    img.save(buf, format=fmt)
    return buf.getvalue()


def _principal(user_id: UUID, role: str = "operator") -> Principal:
    return Principal(
        user_id=user_id,
        role=role,  # type: ignore[arg-type]
        display_name=f"Test {role}",
    )


def _build_service(
    owner_engine: Engine,
    tmp_path: Path,
    *,
    max_upload_bytes: int = 52_428_800,
    max_image_pixels: int = 40_000_000,
    store: BlobStore | None = None,
    factory=None,
) -> tuple[PairIngestService, LocalFsBlobStore]:
    blob_root = tmp_path / "blobs"
    blob_root.mkdir(exist_ok=True)
    local_store = LocalFsBlobStore(blob_root)
    effective_store = store or local_store
    uow_factory = factory or CaptureUnitOfWorkFactory(owner_engine)
    asset_service = AssetService(uow_factory, effective_store)
    service = PairIngestService(
        uow_factory,
        asset_service,
        FixtureCaptureQc(),
        max_upload_bytes=max_upload_bytes,
        max_image_pixels=max_image_pixels,
    )
    return service, local_store


def test_ac9_fixture_qc_deterministic_and_never_passed() -> None:
    qc = FixtureCaptureQc()
    rgb_png = ProbeResult(
        media_type="image/png",
        format_name="PNG",
        mode="RGB",
        width_px=64,
        height_px=48,
        byte_size=1024,
        sha256="a" * 64,
    )
    nir_16 = ProbeResult(
        media_type="image/png",
        format_name="PNG",
        mode="I;16",
        width_px=64,
        height_px=48,
        byte_size=2048,
        sha256="b" * 64,
    )
    rgb_jpeg = ProbeResult(
        media_type="image/jpeg",
        format_name="JPEG",
        mode="RGB",
        width_px=64,
        height_px=48,
        byte_size=512,
        sha256="c" * 64,
    )

    complete: QcResult = qc.evaluate(
        rgb=rgb_png,
        nir=nir_16,
        capture_source="pi5_conveyor_v2",
        rgb_source=io.BytesIO(),
        nir_source=None,
    )
    assert complete == qc.evaluate(
        rgb=rgb_png,
        nir=nir_16,
        capture_source="pi5_conveyor_v2",
        rgb_source=io.BytesIO(),
        nir_source=None,
    )
    assert complete.status == "flagged"
    assert complete.status != "passed"
    assert complete.report == {
        "qc_engine": "fixture",
        "genuine": False,
        "causes": ["qc_not_evaluated"],
    }

    missing = qc.evaluate(
        rgb=rgb_png,
        nir=None,
        capture_source="pi5_conveyor_v2",
        rgb_source=io.BytesIO(),
        nir_source=None,
    )
    assert missing.status == "failed"
    assert missing.status != "passed"
    assert missing.report == {
        "qc_engine": "fixture",
        "genuine": False,
        "causes": ["nir_missing"],
    }

    replay_jpeg = qc.evaluate(
        rgb=rgb_jpeg,
        nir=nir_16,
        capture_source="dataset_replay",
        rgb_source=io.BytesIO(),
        nir_source=None,
    )
    assert replay_jpeg.status == "flagged"
    assert replay_jpeg.status != "passed"
    assert replay_jpeg.report == {
        "qc_engine": "fixture",
        "genuine": False,
        "causes": ["qc_not_evaluated", "lossy_archival_jpeg"],
    }

    replay_missing_jpeg = qc.evaluate(
        rgb=rgb_jpeg,
        nir=None,
        capture_source="dataset_replay",
        rgb_source=io.BytesIO(),
        nir_source=None,
    )
    assert replay_missing_jpeg.status == "failed"
    assert replay_missing_jpeg.status != "passed"
    assert replay_missing_jpeg.report == {
        "qc_engine": "fixture",
        "genuine": False,
        "causes": ["nir_missing", "lossy_archival_jpeg"],
    }


def test_ac1_ac4_valid_png_16bit_nir_and_missing_nir(
    owner_engine: Engine,
    tmp_path: Path,
) -> None:
    users = seed_users(owner_engine)
    device_id = seed_device(owner_engine, users["admin"])
    sample_id = seed_sample(owner_engine, users["operator"])
    session_id = seed_session(
        owner_engine,
        sample_id,
        user_id=users["operator"],
        device_id=device_id,
        capture_source="pi5_conveyor_v2",
    )
    service, store = _build_service(owner_engine, tmp_path)
    op = _principal(users["operator"], "operator")

    rgb_bytes = make_image_bytes(fmt="PNG", mode="RGB", size=(32, 20), color=(10, 20, 30))
    nir_bytes = make_image_bytes(fmt="PNG", mode="I;16", size=(32, 20), color=4096)

    record, replayed = service.ingest(
        op,
        session_id,
        metadata=PairMetadataIn(
            frame_index=0,
            captured_at=datetime(2026, 12, 8, 8, 0, tzinfo=UTC),
            pairing_method="sequential_capture",
            camera_telemetry={"exposure_us": 1200},
        ),
        rgb_source=io.BytesIO(rgb_bytes),
        nir_source=io.BytesIO(nir_bytes),
    )
    assert replayed is False
    assert record.width_px == 32
    assert record.height_px == 20
    assert record.rgb_sha256 == _sha256(rgb_bytes)
    assert record.nir_sha256 == _sha256(nir_bytes)
    assert record.qc_status == "flagged"
    assert record.qc_report_json == {
        "qc_engine": "fixture",
        "genuine": False,
        "causes": ["qc_not_evaluated"],
    }
    assert record.ingested_via == "api_upload"
    assert record.ingested_by_user_id == users["operator"]

    with store.open_verified(record.rgb_sha256) as s:
        assert s.read() == rgb_bytes
    assert record.nir_sha256 is not None
    with store.open_verified(record.nir_sha256) as s:
        assert s.read() == nir_bytes

    # AC4: missing NIR -> failed / nir_missing, nir_sha256 is None
    record_no_nir, replayed2 = service.ingest(
        op,
        session_id,
        metadata=PairMetadataIn(frame_index=1, pairing_method="manual_pairing"),
        rgb_source=io.BytesIO(rgb_bytes),
        nir_source=None,
    )
    assert replayed2 is False
    assert record_no_nir.nir_sha256 is None
    assert record_no_nir.qc_status == "failed"
    assert record_no_nir.qc_report_json == {
        "qc_engine": "fixture",
        "genuine": False,
        "causes": ["nir_missing"],
    }

    # Legacy Pi NoIR 3-channel RGB NIR and TIFF 16-bit NIR are also accepted
    nir_rgb = make_image_bytes(fmt="TIFF", mode="RGB", size=(32, 20), color=(90, 90, 90))
    record_noir, _ = service.ingest(
        op,
        session_id,
        metadata=PairMetadataIn(frame_index=2, pairing_method="sequential_capture"),
        rgb_source=io.BytesIO(rgb_bytes),
        nir_source=io.BytesIO(nir_rgb),
    )
    assert record_noir.nir_sha256 == _sha256(nir_rgb)
    assert record_noir.qc_status == "flagged"


def test_ac2_validation_errors_media_types_limits_and_checksums(
    owner_engine: Engine,
    tmp_path: Path,
) -> None:
    users = seed_users(owner_engine)
    device_id = seed_device(owner_engine, users["admin"])
    sample_id = seed_sample(owner_engine, users["admin"])
    session_id = seed_session(
        owner_engine,
        sample_id,
        user_id=users["admin"],
        device_id=device_id,
        capture_source="pi5_conveyor_v2",
    )
    service, _ = _build_service(owner_engine, tmp_path)
    admin = _principal(users["admin"], "admin")

    valid_rgb = make_image_bytes(fmt="PNG", mode="RGB", size=(16, 16))

    # Text bytes -> 415 unsupported_media_type
    with pytest.raises(PairIngestError) as exc:
        service.ingest(
            admin,
            session_id,
            metadata=PairMetadataIn(frame_index=0, pairing_method="sequential_capture"),
            rgb_source=io.BytesIO(b"not an image at all"),
        )
    assert (exc.value.status_code, exc.value.code) == (415, "unsupported_media_type")

    # JPEG in non-replay session -> 415 unsupported_media_type
    jpeg_rgb = make_image_bytes(fmt="JPEG", mode="RGB", size=(16, 16))
    with pytest.raises(PairIngestError) as exc:
        service.ingest(
            admin,
            session_id,
            metadata=PairMetadataIn(frame_index=0, pairing_method="sequential_capture"),
            rgb_source=io.BytesIO(jpeg_rgb),
        )
    assert (exc.value.status_code, exc.value.code) == (415, "unsupported_media_type")

    # RGBA PNG for RGB -> 415 unsupported_media_type
    rgba_png = make_image_bytes(fmt="PNG", mode="RGBA", size=(16, 16), color=(1, 2, 3, 255))
    with pytest.raises(PairIngestError) as exc:
        service.ingest(
            admin,
            session_id,
            metadata=PairMetadataIn(frame_index=0, pairing_method="sequential_capture"),
            rgb_source=io.BytesIO(rgba_png),
        )
    assert (exc.value.status_code, exc.value.code) == (415, "unsupported_media_type")

    # Truncated PNG -> 400 unreadable_image
    with pytest.raises(PairIngestError) as exc:
        service.ingest(
            admin,
            session_id,
            metadata=PairMetadataIn(frame_index=0, pairing_method="sequential_capture"),
            rgb_source=io.BytesIO(valid_rgb[:-12]),
        )
    assert (exc.value.status_code, exc.value.code) == (400, "unreadable_image")

    # Over-bytes -> 413 payload_too_large
    small_byte_service, _ = _build_service(
        owner_engine, tmp_path, max_upload_bytes=len(valid_rgb) - 1
    )
    with pytest.raises(PairIngestError) as exc:
        small_byte_service.ingest(
            admin,
            session_id,
            metadata=PairMetadataIn(frame_index=0, pairing_method="sequential_capture"),
            rgb_source=io.BytesIO(valid_rgb),
        )
    assert (exc.value.status_code, exc.value.code) == (413, "payload_too_large")

    # Over-pixels -> 413 payload_too_large (16*16 = 256 > 100)
    small_px_service, _ = _build_service(owner_engine, tmp_path, max_image_pixels=100)
    with pytest.raises(PairIngestError) as exc:
        small_px_service.ingest(
            admin,
            session_id,
            metadata=PairMetadataIn(frame_index=0, pairing_method="sequential_capture"),
            rgb_source=io.BytesIO(valid_rgb),
        )
    assert (exc.value.status_code, exc.value.code) == (413, "payload_too_large")

    # Dimension mismatch -> 422 pair_dimension_mismatch
    wrong_size_nir = make_image_bytes(fmt="PNG", mode="L", size=(16, 12), color=128)
    with pytest.raises(PairIngestError) as exc:
        service.ingest(
            admin,
            session_id,
            metadata=PairMetadataIn(frame_index=0, pairing_method="sequential_capture"),
            rgb_source=io.BytesIO(valid_rgb),
            nir_source=io.BytesIO(wrong_size_nir),
        )
    assert (exc.value.status_code, exc.value.code) == (422, "pair_dimension_mismatch")

    # Client checksum mismatch -> 422 asset_hash_mismatch (same as AssetService.register)
    with pytest.raises(PairIngestError) as exc:
        service.ingest(
            admin,
            session_id,
            metadata=PairMetadataIn(
                frame_index=0,
                pairing_method="sequential_capture",
                rgb_sha256="f" * 64,
            ),
            rgb_source=io.BytesIO(valid_rgb),
        )
    assert (exc.value.status_code, exc.value.code) == (422, "asset_hash_mismatch")


def test_ac5_replay_conflict_other_operator_and_concurrent_race(
    owner_engine: Engine,
    tmp_path: Path,
) -> None:
    users = seed_users(owner_engine)
    other_operator_id = uuid4()
    from app.models.identity import User

    with owner_engine.begin() as conn:
        conn.execute(
            User.__table__.insert().values(
                id=other_operator_id,
                auth_user_id=uuid4(),
                display_name="Second Operator",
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

    device_id = seed_device(owner_engine, users["admin"])
    sample_id = seed_sample(owner_engine, users["admin"])
    # Admin created session so admin and researcher can both write to it; test replay principal rule
    session_id = seed_session(
        owner_engine,
        sample_id,
        user_id=users["admin"],
        device_id=device_id,
        capture_source="pi5_conveyor_v2",
    )
    service, store = _build_service(owner_engine, tmp_path)
    admin = _principal(users["admin"], "admin")
    researcher = _principal(users["researcher"], "researcher")

    rgb_a = make_image_bytes(fmt="PNG", mode="RGB", size=(12, 12), color=(10, 20, 30))
    nir_a = make_image_bytes(fmt="PNG", mode="L", size=(12, 12), color=77)
    rgb_b = make_image_bytes(fmt="PNG", mode="RGB", size=(12, 12), color=(99, 88, 77))

    created, replayed = service.ingest(
        admin,
        session_id,
        metadata=PairMetadataIn(frame_index=5, pairing_method="sequential_capture"),
        rgb_source=io.BytesIO(rgb_a),
        nir_source=io.BytesIO(nir_a),
    )
    assert replayed is False

    # Identical replay by same caller -> replayed=True, same id
    same, replayed2 = service.ingest(
        admin,
        session_id,
        metadata=PairMetadataIn(frame_index=5, pairing_method="sequential_capture"),
        rgb_source=io.BytesIO(rgb_a),
        nir_source=io.BytesIO(nir_a),
    )
    assert replayed2 is True
    assert same.id == created.id

    # Changed bytes on same frame -> 409 immutable_record; original row and blobs unchanged
    with pytest.raises(PairIngestError) as exc:
        service.ingest(
            admin,
            session_id,
            metadata=PairMetadataIn(frame_index=5, pairing_method="sequential_capture"),
            rgb_source=io.BytesIO(rgb_b),
            nir_source=io.BytesIO(nir_a),
        )
    assert (exc.value.status_code, exc.value.code) == (409, "immutable_record")
    with pytest.raises(BlobNotFound):
        store.open_verified(_sha256(rgb_b))
    fetched = service.get(admin, created.id)
    assert fetched.rgb_sha256 == _sha256(rgb_a)

    # Same hashes by different ingesting principal -> 403 forbidden
    with pytest.raises(PairIngestError) as exc:
        service.ingest(
            researcher,
            session_id,
            metadata=PairMetadataIn(frame_index=5, pairing_method="sequential_capture"),
            rgb_source=io.BytesIO(rgb_a),
            nir_source=io.BytesIO(nir_a),
        )
    assert (exc.value.status_code, exc.value.code) == (403, "forbidden")

    # Changed bytes by a different authorized principal -> 403, not 409 (no slot disclosure)
    with pytest.raises(PairIngestError) as exc:
        service.ingest(
            researcher,
            session_id,
            metadata=PairMetadataIn(frame_index=5, pairing_method="sequential_capture"),
            rgb_source=io.BytesIO(rgb_b),
            nir_source=io.BytesIO(nir_a),
        )
    assert (exc.value.status_code, exc.value.code) == (403, "forbidden")
    assert service.get(admin, created.id).rgb_sha256 == _sha256(rgb_a)

    # Concurrent insert race on uq_image_pairs_session_frame -> catches and re-reads
    real_factory = CaptureUnitOfWorkFactory(owner_engine)
    race_armed = True

    class _RacingPairFactory:
        def read(self):
            return real_factory.read()

        @contextmanager
        def write(self):
            nonlocal race_armed
            if not race_armed:
                with real_factory.write() as s:
                    yield s
                return
            race_armed = False
            with real_factory.write() as winner:
                winner.pairs.add(
                    created.__class__(
                        id=uuid4(),
                        session_id=session_id,
                        frame_index=9,
                        rgb_sha256=_sha256(rgb_a),
                        nir_sha256=_sha256(nir_a),
                        width_px=12,
                        height_px=12,
                        captured_at=None,
                        pairing_method="sequential_capture",
                        camera_telemetry_json=None,
                        qc_status="flagged",
                        qc_report_json={
                            "qc_engine": "fixture",
                            "genuine": False,
                            "causes": ["qc_not_evaluated"],
                        },
                        source_manifest_sha256=None,
                        ingested_via="api_upload",
                        ingested_by_user_id=admin.user_id,
                        ingested_by_device_id=None,
                        created_at=NOW,
                    )
                )
                winner.commit()

            class _LoserPairs:
                def by_session_frame(self, _sid: UUID, _idx: int):
                    return None

                def add(self, _rec):
                    raise UniquenessConflict("session_frame")

            class _LoserScope:
                pairs = _LoserPairs()
                assets = None

                def commit(self) -> None:
                    pass

                def rollback(self) -> None:
                    pass

            # Assets were already registered via real_factory in AssetService
            yield _LoserScope()

    racing_service = PairIngestService(
        _RacingPairFactory(),  # type: ignore[arg-type]
        AssetService(real_factory, store),
        FixtureCaptureQc(),
        max_upload_bytes=52_428_800,
        max_image_pixels=40_000_000,
    )
    raced_rec, raced_replayed = racing_service.ingest(
        admin,
        session_id,
        metadata=PairMetadataIn(frame_index=9, pairing_method="sequential_capture"),
        rgb_source=io.BytesIO(rgb_a),
        nir_source=io.BytesIO(nir_a),
    )
    assert raced_replayed is True
    assert raced_rec.frame_index == 9


def test_ac6_fault_injection_pair_insert_and_blob_write(
    owner_engine: Engine,
    tmp_path: Path,
) -> None:
    users = seed_users(owner_engine)
    device_id = seed_device(owner_engine, users["admin"])
    sample_id = seed_sample(owner_engine, users["operator"])
    session_id = seed_session(
        owner_engine,
        sample_id,
        user_id=users["operator"],
        device_id=device_id,
        capture_source="pi5_conveyor_v2",
    )
    op = _principal(users["operator"], "operator")
    rgb_bytes = make_image_bytes(fmt="PNG", mode="RGB", size=(10, 10), color=(5, 15, 25))
    nir_bytes = make_image_bytes(fmt="PNG", mode="L", size=(10, 10), color=200)

    # 1. Fault in blob store write -> non-2xx (503) and no image_pairs row
    blob_root = tmp_path / "blobs"
    blob_root.mkdir()
    real_store = LocalFsBlobStore(blob_root)

    class _FailingBlobStore:
        fail = True

        @property
        def backend_name(self) -> StorageBackend:
            return real_store.backend_name

        def put(self, source: BinaryIO, *, expected_sha256: str | None = None) -> PutResult:
            if self.fail:
                raise BlobStoreUnavailable()
            return real_store.put(source, expected_sha256=expected_sha256)

        def open_verified(self, sha256: str) -> BinaryIO:
            return real_store.open_verified(sha256)

        def check_ready(self) -> bool:
            return real_store.check_ready()

    failing_store = _FailingBlobStore()
    service, _ = _build_service(owner_engine, tmp_path, store=failing_store)

    with pytest.raises(PairIngestError) as exc:
        service.ingest(
            op,
            session_id,
            metadata=PairMetadataIn(frame_index=0, pairing_method="sequential_capture"),
            rgb_source=io.BytesIO(rgb_bytes),
            nir_source=io.BytesIO(nir_bytes),
        )
    assert exc.value.status_code == 503
    with owner_engine.connect() as conn:
        assert conn.execute(select(ImagePair.__table__)).all() == []

    # 2. Fault in pair repo add -> raises, no image_pairs row; retry succeeds (201)
    failing_store.fail = False
    from app.repositories.capture import SqlImagePairRepository

    original_add = SqlImagePairRepository.add
    fail_once = {"armed": True}

    def _flaky_add(self_repo: SqlImagePairRepository, record) -> None:
        if fail_once["armed"]:
            fail_once["armed"] = False
            raise RuntimeError("injected pair insert failure")
        original_add(self_repo, record)

    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(SqlImagePairRepository, "add", _flaky_add)
    try:
        with pytest.raises(RuntimeError, match="injected pair insert failure"):
            service.ingest(
                op,
                session_id,
                metadata=PairMetadataIn(frame_index=0, pairing_method="sequential_capture"),
                rgb_source=io.BytesIO(rgb_bytes),
                nir_source=io.BytesIO(nir_bytes),
            )
        with owner_engine.connect() as conn:
            assert conn.execute(select(ImagePair.__table__)).all() == []

        recovered, replayed = service.ingest(
            op,
            session_id,
            metadata=PairMetadataIn(frame_index=0, pairing_method="sequential_capture"),
            rgb_source=io.BytesIO(rgb_bytes),
            nir_source=io.BytesIO(nir_bytes),
        )
        assert replayed is False
        assert recovered.frame_index == 0
    finally:
        monkeypatch.undo()


def test_ac7_ac8_operator_ownership_and_dataset_replay_manifest_rules(
    owner_engine: Engine,
    tmp_path: Path,
) -> None:
    users = seed_users(owner_engine)
    device_id = seed_device(owner_engine, users["admin"])
    sample_id = seed_sample(owner_engine, users["admin"])
    replay_session_id = seed_session(
        owner_engine,
        sample_id,
        user_id=users["admin"],
        capture_source="dataset_replay",
    )
    live_session_id = seed_session(
        owner_engine,
        sample_id,
        user_id=users["admin"],
        device_id=device_id,
        capture_source="pi5_conveyor_v2",
    )
    # Session where operator_user_id is set to operator even though device created it
    assigned_session_id = uuid4()
    with owner_engine.begin() as conn:
        conn.execute(
            CaptureSession.__table__.insert().values(
                id=assigned_session_id,
                sample_id=sample_id,
                device_id=device_id,
                capture_source="pi5_conveyor_v2",
                operator_user_id=users["operator"],
                created_by_user_id=None,
                created_by_device_id=device_id,
                started_at=NOW,
                notes=None,
                created_at=NOW,
            )
        )

    service, store = _build_service(owner_engine, tmp_path)
    admin = _principal(users["admin"], "admin")
    operator = _principal(users["operator"], "operator")
    researcher = _principal(users["researcher"], "researcher")

    rgb_png = make_image_bytes(fmt="PNG", mode="RGB", size=(16, 16), color=(12, 34, 56))
    rgb_jpeg = make_image_bytes(fmt="JPEG", mode="RGB", size=(16, 16), color=(12, 34, 56))
    nir_png = make_image_bytes(fmt="PNG", mode="L", size=(16, 16), color=80)
    manifest_bytes = b'{"dataset":"philrice-archive-v1","frame":0}\n'
    manifest_sha = _sha256(manifest_bytes)

    # Operator on admin's session -> 403 on POST
    with pytest.raises(PairIngestError) as exc:
        service.ingest(
            operator,
            live_session_id,
            metadata=PairMetadataIn(frame_index=0, pairing_method="sequential_capture"),
            rgb_source=io.BytesIO(rgb_png),
        )
    assert (exc.value.status_code, exc.value.code) == (403, "forbidden")

    # Operator on session where operator_user_id == operator -> allowed
    op_pair, _ = service.ingest(
        operator,
        assigned_session_id,
        metadata=PairMetadataIn(frame_index=0, pairing_method="sequential_capture"),
        rgb_source=io.BytesIO(rgb_png),
    )
    assert service.get(operator, op_pair.id).id == op_pair.id

    # AC8: Replay session without manifest -> 422
    with pytest.raises(PairIngestError) as exc:
        service.ingest(
            admin,
            replay_session_id,
            metadata=PairMetadataIn(
                frame_index=0,
                pairing_method="archival_timestamp_match",
                source_manifest_sha256=manifest_sha,
            ),
            rgb_source=io.BytesIO(rgb_png),
        )
    assert (exc.value.status_code, exc.value.code) == (422, "validation_error")

    # AC8: Manifest hash != source_manifest_sha256 -> 422
    with pytest.raises(PairIngestError) as exc:
        service.ingest(
            admin,
            replay_session_id,
            metadata=PairMetadataIn(
                frame_index=0,
                pairing_method="archival_timestamp_match",
                source_manifest_sha256="0" * 64,
            ),
            rgb_source=io.BytesIO(rgb_png),
            manifest_source=io.BytesIO(manifest_bytes),
        )
    assert (exc.value.status_code, exc.value.code) == (422, "validation_error")

    # AC8: Manifest on non-replay session -> 422
    with pytest.raises(PairIngestError) as exc:
        service.ingest(
            admin,
            live_session_id,
            metadata=PairMetadataIn(
                frame_index=0,
                pairing_method="sequential_capture",
                source_manifest_sha256=manifest_sha,
            ),
            rgb_source=io.BytesIO(rgb_png),
            manifest_source=io.BytesIO(manifest_bytes),
        )
    assert (exc.value.status_code, exc.value.code) == (422, "validation_error")

    # AC8: Valid replay with JPEG stores source_manifest_sha256 and includes lossy_archival_jpeg
    replay_pair, replayed = service.ingest(
        admin,
        replay_session_id,
        metadata=PairMetadataIn(
            frame_index=0,
            pairing_method="archival_timestamp_match",
            source_manifest_sha256=manifest_sha,
        ),
        rgb_source=io.BytesIO(rgb_jpeg),
        nir_source=io.BytesIO(nir_png),
        manifest_source=io.BytesIO(manifest_bytes),
    )
    assert replayed is False
    assert replay_pair.source_manifest_sha256 == manifest_sha
    with store.open_verified(manifest_sha) as s:
        assert s.read() == manifest_bytes
    assert replay_pair.qc_status == "flagged"
    assert replay_pair.qc_report_json == {
        "qc_engine": "fixture",
        "genuine": False,
        "causes": ["qc_not_evaluated", "lossy_archival_jpeg"],
    }

    # Operator GET on admin's session pair -> 403; researcher GET -> allowed
    with pytest.raises(PairIngestError) as exc:
        service.get(operator, replay_pair.id)
    assert (exc.value.status_code, exc.value.code) == (403, "forbidden")
    assert service.get(researcher, replay_pair.id).id == replay_pair.id
