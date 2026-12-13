"""Detached M2 capture records and storage ports."""

from __future__ import annotations

from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import datetime
from typing import Literal, Protocol
from uuid import UUID

CaptureSource = Literal["dataset_replay", "legacy_rpi_noir", "pi5_conveyor_v2"]
HalMode = Literal["replay", "legacy_pi", "pi5_conveyor"]
DeviceStatus = Literal["active", "retired"]
StorageBackend = Literal["local_fs", "supabase_storage"]
PairingMethod = Literal["sequential_capture", "archival_timestamp_match", "manual_pairing"]
QcStatus = Literal["passed", "flagged", "failed"]
IngestedVia = Literal["api_upload", "edge_sync"]


@dataclass(frozen=True, slots=True)
class UserCreator:
    user_id: UUID


@dataclass(frozen=True, slots=True)
class DeviceCreator:
    device_id: UUID


Creator = UserCreator | DeviceCreator


class UniquenessConflict(Exception):
    """A named capture registry key was already present."""

    def __init__(self, field: str) -> None:
        super().__init__(field)
        self.field = field


@dataclass(frozen=True, slots=True)
class DeviceRecord:
    id: UUID
    display_name: str
    hardware_profile: str
    hal_mode: HalMode
    status: DeviceStatus
    registered_by_user_id: UUID
    created_at: datetime
    last_seen_at: datetime | None
    retired_at: datetime | None


@dataclass(frozen=True, slots=True)
class CultivarRecord:
    id: UUID
    nsic_code: str
    common_name: str | None
    grain_type: str | None
    created_at: datetime


@dataclass(frozen=True, slots=True)
class SampleRecord:
    id: UUID
    sample_code: str
    cultivar_id: UUID | None
    is_pilot: bool
    provenance_note: str | None
    created_by_user_id: UUID
    created_at: datetime
    archived_at: datetime | None
    created_by_display_name: str | None = None


@dataclass(frozen=True, slots=True)
class AssetRecord:
    sha256: str
    first_registered_role: str
    media_type: str
    byte_size: int
    width_px: int | None
    height_px: int | None
    storage_backend: StorageBackend
    created_at: datetime
    purged_at: datetime | None


@dataclass(frozen=True, slots=True)
class CaptureSessionRecord:
    id: UUID
    sample_id: UUID
    device_id: UUID | None
    capture_source: CaptureSource
    operator_user_id: UUID | None
    created_by_user_id: UUID | None
    created_by_device_id: UUID | None
    started_at: datetime
    notes: str | None
    created_at: datetime
    created_by_display_name: str | None = None


@dataclass(frozen=True, slots=True)
class ImagePairRecord:
    id: UUID
    session_id: UUID
    frame_index: int
    rgb_sha256: str
    nir_sha256: str | None
    width_px: int
    height_px: int
    captured_at: datetime | None
    pairing_method: PairingMethod
    camera_telemetry_json: dict[str, object] | None
    qc_status: QcStatus
    qc_report_json: dict[str, object] | None
    source_manifest_sha256: str | None
    ingested_via: IngestedVia
    ingested_by_user_id: UUID | None
    ingested_by_device_id: UUID | None
    created_at: datetime


@dataclass(frozen=True, slots=True)
class PageQuery:
    limit: int
    after: tuple[datetime, UUID] | None = None
    include_archived: bool = False


@dataclass(frozen=True, slots=True)
class SessionPageQuery:
    limit: int
    after: tuple[datetime, UUID] | None = None
    sample_id: UUID | None = None
    operator_user_id: UUID | None = None


@dataclass(frozen=True, slots=True)
class PairPageQuery:
    session_id: UUID
    limit: int
    after: tuple[datetime, UUID] | None = None


@dataclass(frozen=True, slots=True)
class Page:
    items: (
        tuple[CultivarRecord, ...]
        | tuple[SampleRecord, ...]
        | tuple[CaptureSessionRecord, ...]
        | tuple[ImagePairRecord, ...]
    )
    next_after: tuple[datetime, UUID] | None


class CultivarCreateInput(Protocol):
    nsic_code: str
    common_name: str | None
    grain_type: str | None


class SampleCreateInput(Protocol):
    sample_id: UUID | None
    sample_code: str
    cultivar_id: UUID | None
    is_pilot: bool
    provenance_note: str | None


class SessionCreateInput(Protocol):
    session_id: UUID | None
    sample_id: UUID
    device_id: UUID | None
    capture_source: CaptureSource
    started_at: datetime
    notes: str | None
    cultivar_id: UUID | None
    model_fields_set: set[str]


class DeviceRepository(Protocol):
    def get(self, device_id: UUID) -> DeviceRecord | None: ...


class CultivarRepository(Protocol):
    def get(self, cultivar_id: UUID) -> CultivarRecord | None: ...
    def by_nsic_code(self, nsic_code: str) -> CultivarRecord | None: ...
    def page(self, query: PageQuery) -> Page: ...
    def add(self, record: CultivarRecord) -> None: ...


class SampleRepository(Protocol):
    def get(self, sample_id: UUID) -> SampleRecord | None: ...
    def by_sample_code(self, sample_code: str) -> SampleRecord | None: ...
    def page(self, query: PageQuery) -> Page: ...
    def add(self, record: SampleRecord) -> None: ...


class AssetRepository(Protocol):
    def get(self, sha256: str) -> AssetRecord | None: ...
    def add(self, record: AssetRecord) -> None: ...


class CaptureSessionRepository(Protocol):
    def get(self, session_id: UUID) -> CaptureSessionRecord | None: ...
    def page(self, query: SessionPageQuery) -> Page: ...
    def add(self, record: CaptureSessionRecord) -> None: ...


class ImagePairRepository(Protocol):
    def get(self, pair_id: UUID) -> ImagePairRecord | None: ...
    def by_session_frame(self, session_id: UUID, frame_index: int) -> ImagePairRecord | None: ...
    def page_for_session(self, query: PairPageQuery) -> Page: ...
    def add(self, record: ImagePairRecord) -> None: ...


class CaptureUnitOfWorkPort(Protocol):
    devices: DeviceRepository
    cultivars: CultivarRepository
    samples: SampleRepository
    assets: AssetRepository
    sessions: CaptureSessionRepository
    pairs: ImagePairRepository

    def __enter__(self) -> CaptureUnitOfWorkPort: ...
    def __exit__(self, *args: object) -> None: ...
    def commit(self) -> None: ...
    def rollback(self) -> None: ...


class CaptureUnitOfWorkFactoryPort(Protocol):
    def read(self) -> AbstractContextManager[CaptureUnitOfWorkPort]: ...
    def write(self) -> AbstractContextManager[CaptureUnitOfWorkPort]: ...
