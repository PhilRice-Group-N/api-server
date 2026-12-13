"""SQL repositories for detached capture registry records."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from dataclasses import asdict
from uuid import UUID

from sqlalchemy import or_, select, tuple_
from sqlalchemy.engine import Connection, RowMapping
from sqlalchemy.exc import IntegrityError

from app.domain.capture_contract import (
    AssetRecord,
    CaptureSessionRecord,
    CultivarRecord,
    DeviceRecord,
    ImagePairRecord,
    Page,
    PageQuery,
    PairPageQuery,
    SampleRecord,
    SessionPageQuery,
    UniquenessConflict,
)
from app.models.capture import Asset, CaptureSession, Cultivar, Device, ImagePair, Sample
from app.models.identity import User

_DEVICES = Device.__table__
_CULTIVARS = Cultivar.__table__
_SAMPLES = Sample.__table__
_ASSETS = Asset.__table__
_SESSIONS = CaptureSession.__table__
_PAIRS = ImagePair.__table__
_USERS = User.__table__


def _sample_select():
    return select(_SAMPLES, _USERS.c.display_name.label("created_by_display_name")).outerjoin(
        _USERS, _SAMPLES.c.created_by_user_id == _USERS.c.id
    )


def _session_select():
    return select(_SESSIONS, _USERS.c.display_name.label("created_by_display_name")).outerjoin(
        _USERS, _SESSIONS.c.created_by_user_id == _USERS.c.id
    )


def _record(record_type, row: RowMapping | None):
    return record_type(**row) if row is not None else None


def _uniqueness_error(exc: IntegrityError) -> UniquenessConflict | None:
    original = exc.orig
    name = getattr(getattr(original, "diag", None), "constraint_name", None)
    names = {
        "cultivars_pkey": "cultivar_id",
        "uq_cultivars_nsic_code": "nsic_code",
        "samples_pkey": "sample_id",
        "uq_samples_sample_code": "sample_code",
        "assets_pkey": "sha256",
        "capture_sessions_pkey": "session_id",
        "image_pairs_pkey": "image_pair_id",
        "uq_image_pairs_session_frame": "session_frame",
    }
    if name in names:
        return UniquenessConflict(names[name])
    if getattr(original, "sqlite_errorcode", None) in {
        sqlite3.SQLITE_CONSTRAINT_UNIQUE,
        sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY,
    }:
        message = str(original)
        for columns, field in (
            ("cultivars.id", "cultivar_id"),
            ("cultivars.nsic_code", "nsic_code"),
            ("samples.id", "sample_id"),
            ("samples.sample_code", "sample_code"),
            ("assets.sha256", "sha256"),
            ("capture_sessions.id", "session_id"),
            ("image_pairs.id", "image_pair_id"),
            ("image_pairs.session_id, image_pairs.frame_index", "session_frame"),
        ):
            if message == f"UNIQUE constraint failed: {columns}":
                return UniquenessConflict(field)
    return None


def _add(connection: Connection, table, record: object) -> None:
    try:
        values = {key: value for key, value in asdict(record).items() if key in table.c}
        connection.execute(table.insert(), values)
    except IntegrityError as exc:
        conflict = _uniqueness_error(exc)
        if conflict is not None:
            raise conflict from None
        raise


def _page(
    connection: Connection, table, record_type, query: PageQuery, *, archived: bool = False
) -> Page:
    columns = table.c
    statement = select(table)
    if table is _SAMPLES or table is _SESSIONS:
        statement = statement.add_columns(
            _USERS.c.display_name.label("created_by_display_name")
        ).outerjoin(_USERS, table.c.created_by_user_id == _USERS.c.id)
    if archived and not query.include_archived:
        statement = statement.where(columns.archived_at.is_(None))
    if query.after is not None:
        statement = statement.where(tuple_(columns.created_at, columns.id) > query.after)
    statement = statement.order_by(columns.created_at, columns.id).limit(query.limit + 1)
    rows = connection.execute(statement).mappings().all()
    items = tuple(record_type(**row) for row in rows[: query.limit])
    next_after = (items[-1].created_at, items[-1].id) if len(rows) > query.limit and items else None
    return Page(items, next_after)


class SqlDeviceRepository:
    def __init__(self, read_connection: Callable[[], Connection]) -> None:
        self._read_connection = read_connection

    def get(self, device_id: UUID) -> DeviceRecord | None:
        row = (
            self._read_connection()
            .execute(select(_DEVICES).where(_DEVICES.c.id == device_id))
            .mappings()
            .one_or_none()
        )
        return _record(DeviceRecord, row)


class SqlCultivarRepository:
    def __init__(
        self, read_connection: Callable[[], Connection], write_connection: Callable[[], Connection]
    ) -> None:
        self._read_connection = read_connection
        self._write_connection = write_connection

    def get(self, cultivar_id: UUID) -> CultivarRecord | None:
        row = (
            self._read_connection()
            .execute(select(_CULTIVARS).where(_CULTIVARS.c.id == cultivar_id))
            .mappings()
            .one_or_none()
        )
        return _record(CultivarRecord, row)

    def by_nsic_code(self, nsic_code: str) -> CultivarRecord | None:
        row = (
            self._read_connection()
            .execute(select(_CULTIVARS).where(_CULTIVARS.c.nsic_code == nsic_code))
            .mappings()
            .one_or_none()
        )
        return _record(CultivarRecord, row)

    def page(self, query: PageQuery) -> Page:
        return _page(self._read_connection(), _CULTIVARS, CultivarRecord, query)

    def add(self, record: CultivarRecord) -> None:
        _add(self._write_connection(), _CULTIVARS, record)


class SqlSampleRepository:
    def __init__(
        self, read_connection: Callable[[], Connection], write_connection: Callable[[], Connection]
    ) -> None:
        self._read_connection = read_connection
        self._write_connection = write_connection

    def get(self, sample_id: UUID) -> SampleRecord | None:
        row = (
            self._read_connection()
            .execute(_sample_select().where(_SAMPLES.c.id == sample_id))
            .mappings()
            .one_or_none()
        )
        return _record(SampleRecord, row)

    def by_sample_code(self, sample_code: str) -> SampleRecord | None:
        row = (
            self._read_connection()
            .execute(_sample_select().where(_SAMPLES.c.sample_code == sample_code))
            .mappings()
            .one_or_none()
        )
        return _record(SampleRecord, row)

    def page(self, query: PageQuery) -> Page:
        return _page(self._read_connection(), _SAMPLES, SampleRecord, query, archived=True)

    def add(self, record: SampleRecord) -> None:
        _add(self._write_connection(), _SAMPLES, record)


class SqlAssetRepository:
    def __init__(
        self, read_connection: Callable[[], Connection], write_connection: Callable[[], Connection]
    ) -> None:
        self._read_connection = read_connection
        self._write_connection = write_connection

    def get(self, sha256: str) -> AssetRecord | None:
        row = (
            self._read_connection()
            .execute(select(_ASSETS).where(_ASSETS.c.sha256 == sha256))
            .mappings()
            .one_or_none()
        )
        return _record(AssetRecord, row)

    def add(self, record: AssetRecord) -> None:
        _add(self._write_connection(), _ASSETS, record)


class SqlCaptureSessionRepository:
    def __init__(
        self, read_connection: Callable[[], Connection], write_connection: Callable[[], Connection]
    ) -> None:
        self._read_connection = read_connection
        self._write_connection = write_connection

    def get(self, session_id: UUID) -> CaptureSessionRecord | None:
        row = (
            self._read_connection()
            .execute(_session_select().where(_SESSIONS.c.id == session_id))
            .mappings()
            .one_or_none()
        )
        return _record(CaptureSessionRecord, row)

    def page(self, query: SessionPageQuery) -> Page:
        statement = _session_select()
        if query.sample_id is not None:
            statement = statement.where(_SESSIONS.c.sample_id == query.sample_id)
        if query.operator_user_id is not None:
            statement = statement.where(
                or_(
                    _SESSIONS.c.created_by_user_id == query.operator_user_id,
                    _SESSIONS.c.operator_user_id == query.operator_user_id,
                )
            )
        if query.after is not None:
            statement = statement.where(
                tuple_(_SESSIONS.c.created_at, _SESSIONS.c.id) > query.after
            )
        statement = statement.order_by(_SESSIONS.c.created_at, _SESSIONS.c.id).limit(
            query.limit + 1
        )
        rows = self._read_connection().execute(statement).mappings().all()
        items = tuple(CaptureSessionRecord(**row) for row in rows[: query.limit])
        next_after = (
            (items[-1].created_at, items[-1].id) if len(rows) > query.limit and items else None
        )
        return Page(items, next_after)

    def add(self, record: CaptureSessionRecord) -> None:
        _add(self._write_connection(), _SESSIONS, record)


class SqlImagePairRepository:
    def __init__(
        self, read_connection: Callable[[], Connection], write_connection: Callable[[], Connection]
    ) -> None:
        self._read_connection = read_connection
        self._write_connection = write_connection

    def get(self, pair_id: UUID) -> ImagePairRecord | None:
        row = (
            self._read_connection()
            .execute(select(_PAIRS).where(_PAIRS.c.id == pair_id))
            .mappings()
            .one_or_none()
        )
        return _record(ImagePairRecord, row)

    def by_session_frame(self, session_id: UUID, frame_index: int) -> ImagePairRecord | None:
        row = (
            self._read_connection()
            .execute(
                select(_PAIRS).where(
                    _PAIRS.c.session_id == session_id,
                    _PAIRS.c.frame_index == frame_index,
                )
            )
            .mappings()
            .one_or_none()
        )
        return _record(ImagePairRecord, row)

    def page_for_session(self, query: PairPageQuery) -> Page:
        statement = select(_PAIRS).where(_PAIRS.c.session_id == query.session_id)
        if query.after is not None:
            statement = statement.where(tuple_(_PAIRS.c.created_at, _PAIRS.c.id) > query.after)
        statement = statement.order_by(_PAIRS.c.created_at, _PAIRS.c.id).limit(query.limit + 1)
        rows = self._read_connection().execute(statement).mappings().all()
        items = tuple(ImagePairRecord(**row) for row in rows[: query.limit])
        next_after = (
            (items[-1].created_at, items[-1].id) if len(rows) > query.limit and items else None
        )
        return Page(items, next_after)

    def add(self, record: ImagePairRecord) -> None:
        _add(self._write_connection(), _PAIRS, record)
