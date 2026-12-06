"""M2 service behavior with real transactions on both engines."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy import Engine, func, select

from app.db.capture import CaptureUnitOfWorkFactory
from app.db.identity import DatabaseUnitOfWorkFactory
from app.domain.capture_contract import DeviceCreator, UserCreator
from app.domain.identity_contract import Principal
from app.models.capture import CaptureSession, Sample
from app.models.identity import AuditEvent
from app.schemas.capture import CreateCultivarRequest, CreateSampleRequest, CreateSessionRequest
from app.services.capture_registry import (
    CaptureError,
    CaptureSessionService,
    CultivarService,
    SampleService,
    encode_cursor,
)
from tests.capture_support import NOW, seed_cultivar, seed_device, seed_sample, seed_users

pytest_plugins = ("tests.capture_support",)


@pytest.fixture
def context(owner_engine: Engine) -> dict[str, object]:
    users = seed_users(owner_engine)
    c1 = seed_cultivar(owner_engine)
    c2 = seed_cultivar(owner_engine, nsic_code="NSIC Rc 160")
    d1 = seed_device(owner_engine, users["admin"])
    d2 = seed_device(owner_engine, users["admin"])
    sample = seed_sample(owner_engine, users["admin"], cultivar_id=c1, is_pilot=False)
    factory = CaptureUnitOfWorkFactory(owner_engine)
    identity = DatabaseUnitOfWorkFactory(owner_engine)
    return {
        "engine": owner_engine,
        "users": users,
        "c1": c1,
        "c2": c2,
        "d1": d1,
        "d2": d2,
        "sample": sample,
        "cultivars": CultivarService(factory),
        "samples": SampleService(factory, identity),
        "sessions": CaptureSessionService(factory, identity),
    }


def _principal(context: dict[str, object], role: str = "admin") -> Principal:
    return Principal(context["users"][role], role, f"Synthetic {role}")


def _session_request(context: dict[str, object], **changes: object) -> CreateSessionRequest:
    values = {
        "session_id": uuid4(),
        "sample_id": context["sample"],
        "device_id": None,
        "capture_source": "dataset_replay",
        "started_at": NOW,
        "notes": None,
    }
    values.update(changes)
    return CreateSessionRequest(**values)


def _sample_request(context: dict[str, object], **changes: object) -> CreateSampleRequest:
    values = {
        "sample_id": uuid4(),
        "sample_code": f"BAG-{uuid4().hex[:12]}",
        "cultivar_id": context["c1"],
        "is_pilot": False,
    }
    values.update(changes)
    return CreateSampleRequest(**values)


def _assert_error(code: str, status: int, callback) -> CaptureError:
    with pytest.raises(CaptureError) as caught:
        callback()
    assert caught.value.code == code
    assert caught.value.status_code == status
    return caught.value


def test_staff_replay_immutable_changes_and_producer_id(context: dict[str, object]) -> None:
    service = context["sessions"]
    creator = UserCreator(context["users"]["admin"])
    request = _session_request(context)
    first, replayed = service.create(creator, request)
    assert not replayed and first.id == request.session_id
    assert first.device_id is None and first.created_by_user_id == creator.user_id
    second, replayed = service.create(creator, request)
    assert replayed and second == first
    _assert_error(
        "immutable_record",
        409,
        lambda: service.create(creator, request.model_copy(update={"notes": "changed"})),
    )
    _assert_error(
        "immutable_record",
        409,
        lambda: service.create(
            creator, request.model_copy(update={"started_at": NOW + timedelta(seconds=1)})
        ),
    )
    with context["engine"].connect() as conn:
        assert (
            conn.execute(select(func.count()).select_from(CaptureSession.__table__)).scalar_one()
            == 1
        )
        assert (
            conn.execute(select(func.count()).select_from(AuditEvent.__table__)).scalar_one() == 0
        )
    with pytest.raises(ValidationError) as caught:
        CreateSessionRequest(
            session_id="not-a-uuid",
            sample_id=context["sample"],
            capture_source="dataset_replay",
            started_at=NOW,
        )
    assert caught.value.errors()[0]["loc"] == ("session_id",)
    with pytest.raises(ValidationError) as caught:
        CreateSessionRequest(
            sample_id=context["sample"],
            capture_source="legacy_rpi_noir",
            started_at=NOW,
        )
    assert caught.value.errors()[0]["loc"] == ("device_id",)


def test_second_principal_denial_and_audit(context: dict[str, object]) -> None:
    service = context["sessions"]
    request = _session_request(context, device_id=context["d1"])
    service.create(UserCreator(context["users"]["admin"]), request)
    for creator in (
        UserCreator(context["users"]["researcher"]),
        DeviceCreator(context["d1"]),
        DeviceCreator(context["d2"]),
    ):
        attempted = (
            request
            if creator != DeviceCreator(context["d2"])
            else request.model_copy(update={"device_id": context["d2"]})
        )
        _assert_error(
            "forbidden",
            403,
            lambda creator=creator, attempted=attempted: service.create(
                creator, attempted, request_id="req_synthetic"
            ),
        )
    device_request = _session_request(context, device_id=context["d1"])
    service.create(DeviceCreator(context["d1"]), device_request)
    _assert_error(
        "forbidden",
        403,
        lambda: service.create(
            UserCreator(context["users"]["admin"]), device_request, request_id="req_synthetic"
        ),
    )
    _assert_error(
        "forbidden",
        403,
        lambda: service.create(
            DeviceCreator(context["d2"]),
            device_request.model_copy(update={"device_id": context["d2"]}),
            request_id="req_synthetic",
        ),
    )
    researcher_request = _session_request(context)
    service.create(UserCreator(context["users"]["researcher"]), researcher_request)
    _assert_error(
        "forbidden",
        403,
        lambda: service.create(
            UserCreator(context["users"]["admin"]),
            researcher_request,
            request_id="req_synthetic",
        ),
    )
    with context["engine"].connect() as conn:
        denials = (
            conn.execute(select(AuditEvent.__table__).where(AuditEvent.action == "authz.forbidden"))
            .mappings()
            .all()
        )
    assert len(denials) >= 5
    assert all(row["detail_json"] == {} for row in denials)


def test_device_attribution_active_and_retired(context: dict[str, object]) -> None:
    service = context["sessions"]
    device = DeviceCreator(context["d1"])
    _assert_error("forbidden", 403, lambda: service.create(device, _session_request(context)))
    _assert_error(
        "forbidden",
        403,
        lambda: service.create(device, _session_request(context, device_id=context["d2"])),
    )
    retired = seed_device(context["engine"], context["users"]["admin"], status="retired")
    _assert_error(
        "forbidden",
        403,
        lambda: service.create(
            DeviceCreator(retired), _session_request(context, device_id=retired)
        ),
    )
    record, replayed = service.create(device, _session_request(context, device_id=context["d1"]))
    assert not replayed
    assert record.created_by_device_id == context["d1"]
    assert record.created_by_user_id is None and record.operator_user_id is None


def test_cultivar_mismatch_and_pilot_null(context: dict[str, object]) -> None:
    service = context["sessions"]
    creator = UserCreator(context["users"]["admin"])
    service.create(creator, _session_request(context))
    service.create(creator, _session_request(context, cultivar_id=context["c1"]))
    _assert_error(
        "cultivar_mismatch",
        409,
        lambda: service.create(creator, _session_request(context, cultivar_id=context["c2"])),
    )
    _assert_error(
        "cultivar_mismatch",
        409,
        lambda: service.create(creator, _session_request(context, cultivar_id=None)),
    )
    pilot = seed_sample(context["engine"], context["users"]["admin"])
    context["sample"] = pilot
    service.create(creator, _session_request(context))
    service.create(creator, _session_request(context, cultivar_id=None))
    _assert_error(
        "cultivar_mismatch",
        409,
        lambda: service.create(creator, _session_request(context, cultivar_id=context["c1"])),
    )
    with pytest.raises(ValidationError):
        CreateSampleRequest(sample_code="NO-CULTIVAR", is_pilot=False)


def test_archived_sample_replay_and_list(context: dict[str, object]) -> None:
    service = context["sessions"]
    samples = context["samples"]
    creator = UserCreator(context["users"]["admin"])
    request = _session_request(context)
    first, _ = service.create(creator, request)
    with context["engine"].begin() as conn:
        conn.execute(
            Sample.__table__.update().where(Sample.id == context["sample"]).values(archived_at=NOW)
        )
    _assert_error(
        "sample_archived", 409, lambda: service.create(creator, _session_request(context))
    )
    replay, reused = service.create(creator, request)
    assert reused and replay == first
    assert all(item.id != context["sample"] for item in samples.list().items)
    assert any(item.id == context["sample"] for item in samples.list(include_archived=True).items)
    assert samples.get(context["sample"]).archived_at == NOW


def test_sample_replay_denial_conflicts_and_dependencies(context: dict[str, object]) -> None:
    samples = context["samples"]
    admin = _principal(context)
    researcher = _principal(context, "researcher")
    request = _sample_request(context)
    first, reused = samples.create(admin, request)
    assert not reused and first.id == request.sample_id
    again, reused = samples.create(admin, request)
    assert reused and again == first
    _assert_error(
        "forbidden", 403, lambda: samples.create(researcher, request, request_id="req_synthetic")
    )
    researcher_request = _sample_request(context)
    samples.create(researcher, researcher_request)
    _assert_error(
        "forbidden",
        403,
        lambda: samples.create(admin, researcher_request, request_id="req_synthetic"),
    )
    _assert_error(
        "immutable_record",
        409,
        lambda: samples.create(admin, request.model_copy(update={"sample_code": "DIFFERENT"})),
    )
    duplicate = _assert_error(
        "sample_code_exists",
        409,
        lambda: samples.create(admin, _sample_request(context, sample_code=request.sample_code)),
    )
    assert duplicate.details == {"sample_id": str(request.sample_id)}
    missing = _assert_error(
        "missing_dependency",
        422,
        lambda: samples.create(admin, _sample_request(context, cultivar_id=uuid4())),
    )
    assert missing.details == {"field": "cultivar_id"}
    with context["engine"].connect() as conn:
        assert (
            conn.execute(select(func.count()).select_from(AuditEvent.__table__)).scalar_one() == 2
        )


def test_cultivar_duplicate_and_unknown_device(context: dict[str, object]) -> None:
    cultivars = context["cultivars"]
    first = cultivars.create(CreateCultivarRequest(nsic_code="NSIC Rc 999"))
    duplicate = _assert_error(
        "cultivar_exists",
        409,
        lambda: cultivars.create(CreateCultivarRequest(nsic_code="NSIC Rc 999")),
    )
    assert duplicate.details == {"cultivar_id": str(first.id)}
    missing = _assert_error(
        "missing_dependency",
        422,
        lambda: context["sessions"].create(
            UserCreator(context["users"]["admin"]),
            _session_request(context, device_id=uuid4()),
        ),
    )
    assert missing.details == {"field": "device_id"}


@pytest.mark.parametrize("same_creator", [True, False])
def test_concurrent_first_session_submission(
    context: dict[str, object], same_creator: bool
) -> None:
    service = context["sessions"]
    request = _session_request(context)
    barrier = Barrier(2)
    first = UserCreator(context["users"]["admin"])
    second = first if same_creator else UserCreator(context["users"]["researcher"])

    def submit(creator: UserCreator) -> str:
        barrier.wait(timeout=10)
        try:
            _, replayed = service.create(creator, request)
            return "200" if replayed else "201"
        except CaptureError as exc:
            return str(exc.status_code)

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(submit, creator) for creator in (first, second)]
        results = sorted(future.result(timeout=20) for future in futures)
    assert results == (["200", "201"] if same_creator else ["201", "403"])
    with context["engine"].connect() as conn:
        assert (
            conn.execute(select(func.count()).select_from(CaptureSession.__table__)).scalar_one()
            == 1
        )


def test_pagination_limit_and_cursor_round_trip(context: dict[str, object]) -> None:
    samples = context["samples"]
    admin = _principal(context)
    created = [samples.create(admin, _sample_request(context))[0] for _ in range(3)]
    seen: list[tuple[object, UUID]] = []
    after = None
    while True:
        page = samples.list(limit=1, after=after)
        seen.extend((row.created_at, row.id) for row in page.items)
        if page.next_after is None:
            break
        after = encode_cursor(*page.next_after)
    assert {created_row.id for created_row in created}.issubset({row_id for _, row_id in seen})
    assert seen == sorted(seen)
    assert len(seen) == len(set(seen))
    _assert_error("validation_error", 422, lambda: samples.list(limit=0))
    _assert_error("validation_error", 422, lambda: samples.list(limit=1001))
    error = _assert_error("validation_error", 422, lambda: samples.list(after="bad-cursor"))
    assert error.details["errors"][0]["loc"] == ["query", "after"]
    cultivars = context["cultivars"]
    page = cultivars.list(limit=1)
    assert len(page.items) == 1 and page.next_after is not None
    second = cultivars.list(limit=1, after=encode_cursor(*page.next_after))
    assert len(second.items) == 1 and second.items[0].id != page.items[0].id


def test_session_replay_precedes_sample_validation(context: dict[str, object]) -> None:
    service = context["sessions"]
    admin = UserCreator(context["users"]["admin"])
    researcher = UserCreator(context["users"]["researcher"])
    request = _session_request(context)
    created, replayed = service.create(admin, request)
    assert not replayed

    _assert_error(
        "forbidden",
        403,
        lambda: service.create(researcher, request.model_copy(update={"sample_id": uuid4()})),
    )
    _assert_error(
        "immutable_record",
        409,
        lambda: service.create(admin, request.model_copy(update={"sample_id": uuid4()})),
    )
    replayed_record, is_replayed = service.create(admin, request)
    assert is_replayed is True and replayed_record == created

    c1_record, c1_replayed = service.create(
        admin, request.model_copy(update={"cultivar_id": context["c1"]})
    )
    assert c1_replayed is True and c1_record == created

    _assert_error(
        "cultivar_mismatch",
        409,
        lambda: service.create(admin, request.model_copy(update={"cultivar_id": context["c2"]})),
    )
    _assert_error(
        "cultivar_mismatch",
        409,
        lambda: service.create(admin, request.model_copy(update={"cultivar_id": None})),
    )

    with context["engine"].connect() as conn:
        assert (
            conn.execute(select(func.count()).select_from(CaptureSession.__table__)).scalar_one()
            == 1
        )
