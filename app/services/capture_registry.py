"""M2 capture registration, replay and ownership rules."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID, uuid4

from app.db.utc import utc_now
from app.domain.capture_contract import (
    CaptureSessionRecord,
    CaptureUnitOfWorkFactoryPort,
    Creator,
    CultivarCreateInput,
    CultivarRecord,
    DeviceCreator,
    Page,
    PageQuery,
    SampleCreateInput,
    SampleRecord,
    SessionCreateInput,
    SessionPageQuery,
    UniquenessConflict,
    UserCreator,
)
from app.domain.identity_contract import AuditEventRecord, Principal, StorageUnavailable
from app.services.account_lifecycle import decode_cursor, encode_cursor

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class CaptureError(Exception):
    code: str
    status_code: int
    message: str
    details: dict[str, object]


class _OtherCreator(Exception):
    pass


def _error(code: str, status: int, message: str, **details: object) -> CaptureError:
    return CaptureError(code, status, message, details)


def _database_error() -> CaptureError:
    return _error("database_unavailable", 503, "The database is temporarily unavailable.")


def _parse_after(after: str | None) -> tuple[datetime, UUID] | None:
    if after is None:
        return None
    try:
        return decode_cursor(after)
    except ValueError:
        raise _error(
            "validation_error",
            422,
            "Request validation failed.",
            errors=[
                {
                    "type": "value_error",
                    "loc": ["query", "after"],
                    "msg": "Invalid pagination cursor.",
                }
            ],
        ) from None


def _same_creator(record: CaptureSessionRecord, creator: Creator) -> bool:
    if isinstance(creator, UserCreator):
        return record.created_by_user_id == creator.user_id and record.created_by_device_id is None
    return record.created_by_device_id == creator.device_id and record.created_by_user_id is None


def _same_session(record: CaptureSessionRecord, request: SessionCreateInput) -> bool:
    return (
        record.sample_id == request.sample_id
        and record.device_id == request.device_id
        and record.capture_source == request.capture_source
        and record.started_at == request.started_at.astimezone(UTC)
        and record.notes == request.notes
    )


def _same_sample(record: SampleRecord, request: SampleCreateInput) -> bool:
    return (
        record.sample_code == request.sample_code
        and record.cultivar_id == request.cultivar_id
        and record.is_pilot == request.is_pilot
        and record.provenance_note == request.provenance_note
    )


def _best_effort_denial(
    identity_factory: object | None, creator: Creator, request_id: str | None
) -> None:
    if identity_factory is None:
        return
    try:
        event = AuditEventRecord(
            id=uuid4(),
            occurred_at=utc_now(),
            actor_type="user" if isinstance(creator, UserCreator) else "device",
            actor_id=creator.user_id if isinstance(creator, UserCreator) else creator.device_id,
            action="authz.forbidden",
            entity_type=None,
            entity_id=None,
            outcome="denied",
            request_id=request_id,
            detail={},
        )
        with identity_factory.write() as scope:  # type: ignore[attr-defined]
            scope.audit.append(event)
            scope.commit()
    except Exception:
        logger.warning("Best-effort capture ownership denial audit failed")


class CultivarService:
    def __init__(self, factory: CaptureUnitOfWorkFactoryPort) -> None:
        self.factory = factory

    def get(self, cultivar_id: UUID) -> CultivarRecord:
        try:
            with self.factory.read() as scope:
                record = scope.cultivars.get(cultivar_id)
        except StorageUnavailable:
            raise _database_error() from None
        if record is None:
            raise _error("not_found", 404, "Cultivar was not found.")
        return record

    def list(self, *, after: str | None = None, limit: int = 100) -> Page:
        if not 1 <= limit <= 1000:
            raise _error("validation_error", 422, "Request validation failed.")
        query = PageQuery(limit=limit, after=_parse_after(after))
        try:
            with self.factory.read() as scope:
                return scope.cultivars.page(query)
        except StorageUnavailable:
            raise _database_error() from None

    def create(self, request: CultivarCreateInput) -> CultivarRecord:
        record = CultivarRecord(
            uuid4(), request.nsic_code, request.common_name, request.grain_type, utc_now()
        )
        try:
            with self.factory.write() as scope:
                existing = scope.cultivars.by_nsic_code(request.nsic_code)
                if existing is not None:
                    raise _error(
                        "cultivar_exists",
                        409,
                        "Cultivar already exists.",
                        cultivar_id=str(existing.id),
                    )
                scope.cultivars.add(record)
                scope.commit()
        except UniquenessConflict as exc:
            if exc.field == "nsic_code":
                try:
                    with self.factory.read() as scope:
                        existing = scope.cultivars.by_nsic_code(request.nsic_code)
                except StorageUnavailable:
                    raise _database_error() from None
                if existing is not None:
                    raise _error(
                        "cultivar_exists",
                        409,
                        "Cultivar already exists.",
                        cultivar_id=str(existing.id),
                    ) from None
            raise
        except StorageUnavailable:
            raise _database_error() from None
        return record


class SampleService:
    def __init__(
        self, factory: CaptureUnitOfWorkFactoryPort, identity_factory: object | None = None
    ) -> None:
        self.factory = factory
        self.identity_factory = identity_factory

    def get(self, sample_id: UUID) -> SampleRecord:
        try:
            with self.factory.read() as scope:
                record = scope.samples.get(sample_id)
        except StorageUnavailable:
            raise _database_error() from None
        if record is None:
            raise _error("not_found", 404, "Sample was not found.")
        return record

    def list(
        self, *, after: str | None = None, limit: int = 100, include_archived: bool = False
    ) -> Page:
        if not 1 <= limit <= 1000:
            raise _error("validation_error", 422, "Request validation failed.")
        query = PageQuery(limit=limit, after=_parse_after(after), include_archived=include_archived)
        try:
            with self.factory.read() as scope:
                return scope.samples.page(query)
        except StorageUnavailable:
            raise _database_error() from None

    def _replay(
        self, record: SampleRecord, creator: UserCreator, request: SampleCreateInput
    ) -> tuple[SampleRecord, bool]:
        if record.created_by_user_id != creator.user_id:
            raise _OtherCreator
        if not _same_sample(record, request):
            raise _error("immutable_record", 409, "This sample identity is immutable.")
        return record, True

    def create(
        self, principal: Principal, request: SampleCreateInput, *, request_id: str | None = None
    ) -> tuple[SampleRecord, bool]:
        creator = UserCreator(principal.user_id)
        record = SampleRecord(
            id=request.sample_id or uuid4(),
            sample_code=request.sample_code,
            cultivar_id=request.cultivar_id,
            is_pilot=request.is_pilot,
            provenance_note=request.provenance_note,
            created_by_user_id=principal.user_id,
            created_at=utc_now(),
            archived_at=None,
        )
        try:
            try:
                with self.factory.write() as scope:
                    if request.sample_id is not None:
                        existing = scope.samples.get(request.sample_id)
                        if existing is not None:
                            result = self._replay(existing, creator, request)
                            scope.commit()
                            return result
                    if (
                        request.cultivar_id is not None
                        and scope.cultivars.get(request.cultivar_id) is None
                    ):
                        raise _error(
                            "missing_dependency",
                            422,
                            "A referenced record was not found.",
                            field="cultivar_id",
                        )
                    existing_code = scope.samples.by_sample_code(request.sample_code)
                    if existing_code is not None:
                        raise _error(
                            "sample_code_exists",
                            409,
                            "Sample code already exists.",
                            sample_id=str(existing_code.id),
                        )
                    scope.samples.add(record)
                    created = scope.samples.get(record.id)
                    scope.commit()
                    assert created is not None
                    return created, False
            except UniquenessConflict as exc:
                with self.factory.read() as scope:
                    if exc.field == "sample_id" and request.sample_id is not None:
                        existing = scope.samples.get(request.sample_id)
                        if existing is not None:
                            return self._replay(existing, creator, request)
                    if exc.field == "sample_code":
                        existing = scope.samples.by_sample_code(request.sample_code)
                        if existing is not None:
                            raise _error(
                                "sample_code_exists",
                                409,
                                "Sample code already exists.",
                                sample_id=str(existing.id),
                            ) from None
                raise
        except _OtherCreator:
            _best_effort_denial(self.identity_factory, creator, request_id)
            raise _error("forbidden", 403, "This action is not permitted.") from None
        except StorageUnavailable:
            raise _database_error() from None


class CaptureSessionService:
    def __init__(
        self, factory: CaptureUnitOfWorkFactoryPort, identity_factory: object | None = None
    ) -> None:
        self.factory = factory
        self.identity_factory = identity_factory

    def get(
        self, session_id: UUID, principal: Principal, *, request_id: str | None = None
    ) -> CaptureSessionRecord:
        try:
            with self.factory.read() as scope:
                record = scope.sessions.get(session_id)
        except StorageUnavailable:
            raise _database_error() from None
        if record is None:
            raise _error("not_found", 404, "Session was not found.")
        if principal.role == "operator" and principal.user_id not in {
            record.created_by_user_id,
            record.operator_user_id,
        }:
            _best_effort_denial(self.identity_factory, UserCreator(principal.user_id), request_id)
            raise _error("forbidden", 403, "This action is not permitted.")
        return record

    def list(
        self,
        principal: Principal,
        *,
        sample_id: UUID | None = None,
        after: str | None = None,
        limit: int = 100,
    ) -> Page:
        if not 1 <= limit <= 1000:
            raise _error("validation_error", 422, "Request validation failed.")
        operator_user_id = principal.user_id if principal.role == "operator" else None
        query = SessionPageQuery(
            limit=limit,
            after=_parse_after(after),
            sample_id=sample_id,
            operator_user_id=operator_user_id,
        )
        try:
            with self.factory.read() as scope:
                return scope.sessions.page(query)
        except StorageUnavailable:
            raise _database_error() from None

    def _replay(
        self, record: CaptureSessionRecord, creator: Creator, request: SessionCreateInput
    ) -> tuple[CaptureSessionRecord, bool]:
        if not _same_creator(record, creator):
            raise _OtherCreator
        if not _same_session(record, request):
            raise _error("immutable_record", 409, "This session identity is immutable.")
        return record, True

    def create(
        self, creator: Creator, request: SessionCreateInput, *, request_id: str | None = None
    ) -> tuple[CaptureSessionRecord, bool]:
        if request.started_at.utcoffset() is None:
            raise _error("validation_error", 422, "Request validation failed.")
        if isinstance(creator, DeviceCreator) and (
            request.device_id is None or request.device_id != creator.device_id
        ):
            raise _error("forbidden", 403, "This action is not permitted.")
        if request.device_id is None and request.capture_source != "dataset_replay":
            raise _error(
                "validation_error",
                422,
                "Request validation failed.",
                errors=[
                    {
                        "type": "value_error",
                        "loc": ["body", "device_id"],
                        "msg": "A capture device is required for this source.",
                    }
                ],
            )
        record = CaptureSessionRecord(
            id=request.session_id or uuid4(),
            sample_id=request.sample_id,
            device_id=request.device_id,
            capture_source=request.capture_source,
            operator_user_id=None,
            created_by_user_id=creator.user_id if isinstance(creator, UserCreator) else None,
            created_by_device_id=creator.device_id if isinstance(creator, DeviceCreator) else None,
            started_at=request.started_at.astimezone(UTC),
            notes=request.notes,
            created_at=utc_now(),
        )
        try:
            try:
                with self.factory.write() as scope:
                    if isinstance(creator, DeviceCreator):
                        device = scope.devices.get(creator.device_id)
                        if device is None or device.status != "active":
                            raise _error("forbidden", 403, "This action is not permitted.")
                    if request.session_id is not None:
                        existing = scope.sessions.get(request.session_id)
                        if existing is not None:
                            result = self._replay(existing, creator, request)
                            if "cultivar_id" in request.model_fields_set:
                                sample = scope.samples.get(existing.sample_id)
                                if sample is not None and request.cultivar_id != sample.cultivar_id:
                                    raise _error(
                                        "cultivar_mismatch",
                                        409,
                                        "Cultivar does not match the sample.",
                                    )
                            scope.commit()
                            return result
                    sample = scope.samples.get(request.sample_id)
                    if sample is None:
                        raise _error("not_found", 404, "Sample was not found.")
                    if (
                        "cultivar_id" in request.model_fields_set
                        and request.cultivar_id != sample.cultivar_id
                    ):
                        raise _error(
                            "cultivar_mismatch", 409, "Cultivar does not match the sample."
                        )
                    if sample.archived_at is not None:
                        raise _error("sample_archived", 409, "Sample is archived.")
                    if (
                        request.device_id is not None
                        and scope.devices.get(request.device_id) is None
                    ):
                        raise _error(
                            "missing_dependency",
                            422,
                            "A referenced record was not found.",
                            field="device_id",
                        )
                    scope.sessions.add(record)
                    created = scope.sessions.get(record.id)
                    scope.commit()
                    assert created is not None
                    return created, False
            except UniquenessConflict as exc:
                if exc.field == "session_id" and request.session_id is not None:
                    with self.factory.read() as scope:
                        existing = scope.sessions.get(request.session_id)
                    if existing is not None:
                        return self._replay(existing, creator, request)
                raise
        except _OtherCreator:
            _best_effort_denial(self.identity_factory, creator, request_id)
            raise _error("forbidden", 403, "This action is not permitted.") from None
        except StorageUnavailable:
            raise _database_error() from None


__all__ = [
    "CaptureError",
    "CaptureSessionService",
    "CultivarService",
    "SampleService",
    "encode_cursor",
]
