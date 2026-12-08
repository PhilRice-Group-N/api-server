"""Owned, synthetic capture rows shared by the M2 acceptance tests."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine

from app.db.engine import create_db_engine
from app.models.capture import Asset, CaptureSession, Cultivar, Device, ImagePair, Sample
from app.models.identity import User

NOW = datetime(2026, 12, 6, 12, 0, 0, tzinfo=UTC)
HASH_A = "a" * 64
HASH_B = "b" * 64
HASH_C = "c" * 64


@pytest.fixture
def owner_engine(migrated_db_url: str) -> Iterator[Engine]:
    engine = create_db_engine(migrated_db_url)
    try:
        yield engine
    finally:
        engine.dispose()


def seed_users(engine: Engine) -> dict[str, UUID]:
    ids = {role: uuid4() for role in ("admin", "researcher", "operator", "evaluator", "inactive")}
    with engine.begin() as connection:
        for role, user_id in ids.items():
            bootstrap = role == "admin"
            inactive = role == "inactive"
            connection.execute(
                User.__table__.insert().values(
                    id=user_id,
                    auth_user_id=uuid4(),
                    display_name=f"Synthetic {role}",
                    role="operator" if inactive else role,
                    is_active=not inactive,
                    creation_source="bootstrap" if bootstrap else "admin",
                    bootstrap_slot=1 if bootstrap else None,
                    created_by_user_id=None if bootstrap else ids["admin"],
                    created_at=NOW,
                    updated_at=NOW,
                    deactivated_at=NOW if inactive else None,
                    deactivated_by_user_id=ids["admin"] if inactive else None,
                    version=1,
                )
            )
    return ids


def seed_cultivar(
    engine: Engine, *, nsic_code: str = "NSIC Rc 222", id: UUID | None = None
) -> UUID:
    cultivar_id = id or uuid4()
    with engine.begin() as connection:
        connection.execute(
            Cultivar.__table__.insert().values(
                id=cultivar_id,
                nsic_code=nsic_code,
                common_name=None,
                grain_type=None,
                created_at=NOW,
            )
        )
    return cultivar_id


def seed_device(
    engine: Engine, admin_id: UUID, *, status: str = "active", id: UUID | None = None
) -> UUID:
    device_id = id or uuid4()
    with engine.begin() as connection:
        connection.execute(
            Device.__table__.insert().values(
                id=device_id,
                display_name="Synthetic capture device",
                hardware_profile="legacy_rpi_noir",
                hal_mode="legacy_pi",
                status=status,
                registered_by_user_id=admin_id,
                created_at=NOW,
                last_seen_at=None,
                retired_at=NOW if status == "retired" else None,
            )
        )
    return device_id


def seed_sample(
    engine: Engine,
    creator_id: UUID,
    *,
    cultivar_id: UUID | None = None,
    is_pilot: bool = True,
    sample_code: str | None = None,
    archived_at: datetime | None = None,
    id: UUID | None = None,
) -> UUID:
    sample_id = id or uuid4()
    with engine.begin() as connection:
        connection.execute(
            Sample.__table__.insert().values(
                id=sample_id,
                sample_code=sample_code or f"BAG-{sample_id.hex[:12]}",
                cultivar_id=cultivar_id,
                is_pilot=is_pilot,
                provenance_note=None,
                created_by_user_id=creator_id,
                created_at=NOW,
                archived_at=archived_at,
            )
        )
    return sample_id


def seed_session(
    engine: Engine,
    sample_id: UUID,
    *,
    user_id: UUID | None = None,
    device_id: UUID | None = None,
    device_creator_id: UUID | None = None,
    capture_source: str = "dataset_replay",
    id: UUID | None = None,
) -> UUID:
    session_id = id or uuid4()
    with engine.begin() as connection:
        connection.execute(
            CaptureSession.__table__.insert().values(
                id=session_id,
                sample_id=sample_id,
                device_id=device_id,
                capture_source=capture_source,
                operator_user_id=None,
                created_by_user_id=user_id,
                created_by_device_id=device_creator_id,
                started_at=NOW,
                notes=None,
                created_at=NOW,
            )
        )
    return session_id


def seed_asset(engine: Engine, sha256: str = HASH_A) -> str:
    with engine.begin() as connection:
        connection.execute(
            Asset.__table__.insert().values(
                sha256=sha256,
                first_registered_role="rgb",
                media_type="image/png",
                byte_size=1,
                width_px=1,
                height_px=1,
                storage_backend="local_fs",
                created_at=NOW,
                purged_at=None,
            )
        )
    return sha256


def seed_pair(
    engine: Engine,
    session_id: UUID,
    *,
    rgb_sha256: str = HASH_A,
    nir_sha256: str | None = None,
    source_manifest_sha256: str | None = None,
    user_id: UUID | None,
    device_id: UUID | None = None,
    id: UUID | None = None,
) -> UUID:
    pair_id = id or uuid4()
    with engine.begin() as connection:
        connection.execute(
            ImagePair.__table__.insert().values(
                id=pair_id,
                session_id=session_id,
                frame_index=0,
                rgb_sha256=rgb_sha256,
                nir_sha256=nir_sha256,
                width_px=1,
                height_px=1,
                captured_at=None,
                pairing_method="sequential_capture",
                camera_telemetry_json=None,
                qc_status="passed",
                qc_report_json=None,
                source_manifest_sha256=source_manifest_sha256,
                ingested_via="api_upload" if user_id is not None else "edge_sync",
                ingested_by_user_id=user_id,
                ingested_by_device_id=device_id,
                created_at=NOW,
            )
        )
    return pair_id
