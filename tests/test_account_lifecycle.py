"""Package L lifecycle, fault, audit, and route contract coverage."""

from __future__ import annotations

import logging
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from threading import Barrier
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.config import Settings
from app.domain.identity_contract import Principal, ProviderIdentity, UserChanges, UserRecord
from app.integrations.fake_auth_admin import FakeAuthAdmin, ProviderFault
from app.main import create_app
from app.security.dependencies import get_principal
from app.services.account_lifecycle import AccountLifecycleService, LifecycleError
from scripts.account_admin import AdminOperationError, bootstrap_admin, recover_admin
from tests.fakes.identity import FakeAuditRepository, FakeIdentityStorage, FakeUnitOfWork

NOW = datetime(2026, 12, 4, tzinfo=UTC)
ADMIN_ID = UUID("00000000-0000-0000-0000-000000000001")
ADMIN_AUTH_ID = UUID("00000000-0000-0000-0000-000000000011")


def _record(
    user_id: UUID,
    auth_user_id: UUID,
    *,
    role: str = "admin",
    active: bool = True,
    creator: UUID | None = None,
    source: str | None = None,
    bootstrap_slot: int | None = None,
    version: int = 1,
) -> UserRecord:
    resolved_source = source or ("bootstrap" if bootstrap_slot else "admin")
    return UserRecord(
        id=user_id,
        auth_user_id=auth_user_id,
        display_name="Synthetic Administrator" if role == "admin" else "Synthetic User",
        role=role,  # type: ignore[arg-type]
        is_active=active,
        creation_source=resolved_source,  # type: ignore[arg-type]
        bootstrap_slot=bootstrap_slot,
        created_by_user_id=creator,
        created_at=NOW,
        updated_at=NOW,
        deactivated_at=None if active else NOW,
        deactivated_by_user_id=creator if not active else None,
        version=version,
    )


def _storage(*records: UserRecord) -> FakeIdentityStorage:
    storage = FakeIdentityStorage(clock=lambda: NOW)
    if records:
        with storage.write() as scope:
            scope.acquire_admin_guard()
            for record in records:
                scope.users.insert(record)
            scope.commit()
    return storage


def _provider(auth_id: UUID, *, email: str = "synthetic@example.test") -> FakeAuthAdmin:
    return FakeAuthAdmin(
        (
            ProviderIdentity(
                auth_user_id=auth_id,
                email_normalized=email,
                email_confirmed=True,
                banned=False,
                anonymous=False,
            ),
        )
    )


def _service(storage: FakeIdentityStorage, provider: FakeAuthAdmin) -> AccountLifecycleService:
    return AccountLifecycleService(storage, provider)


def test_link_and_patch_commit_audit_with_user_and_never_store_provider_data() -> None:
    storage = _storage(_record(ADMIN_ID, ADMIN_AUTH_ID, bootstrap_slot=1))
    actor = Principal(ADMIN_ID, "admin", "Synthetic Administrator")
    user_auth_id = uuid4()
    service = _service(storage, _provider(user_auth_id))

    linked, replayed = service.link(
        auth_user_id=user_auth_id,
        expected_email="SYNTHETIC@example.test",
        display_name="Synthetic User",
        role="researcher",
        actor=actor,
        request_id="req_00000000000000000000000000000001",
    )
    assert replayed is False
    assert linked.is_active and linked.version == 1
    assert storage.audit_events[-1].action == "user.created"
    assert storage.audit_events[-1].request_id == "req_00000000000000000000000000000001"
    assert "synthetic@example.test" not in repr(storage.audit_events)

    updated = service.patch(
        user_id=linked.id,
        expected_version=1,
        display_name="Renamed Synthetic User",
        role=None,
        is_active=None,
        actor=actor,
        request_id="req_00000000000000000000000000000002",
    )
    assert updated.version == 2
    assert storage.audit_events[-1].action == "user.updated"
    with storage.read() as scope:
        assert scope.users.get(linked.id) == updated


def test_success_audit_failure_rolls_back_account_mutation(monkeypatch) -> None:
    storage = _storage(_record(ADMIN_ID, ADMIN_AUTH_ID, bootstrap_slot=1))
    actor = Principal(ADMIN_ID, "admin", "Synthetic Administrator")
    auth_id = uuid4()

    def fail_append(_self, _event):
        raise OSError("synthetic-audit-store-failure")

    monkeypatch.setattr(FakeAuditRepository, "append", fail_append)
    with pytest.raises(OSError, match="synthetic-audit-store-failure"):
        _service(storage, _provider(auth_id)).link(
            auth_user_id=auth_id,
            expected_email="synthetic@example.test",
            display_name="Synthetic User",
            role="operator",
            actor=actor,
            request_id=None,
        )
    with storage.read() as scope:
        assert scope.users.by_auth_uid(auth_id) is None


def test_denied_last_admin_and_stale_version_do_not_mutate_even_if_denial_audit_fails(
    monkeypatch,
    caplog,
) -> None:
    storage = _storage(_record(ADMIN_ID, ADMIN_AUTH_ID, bootstrap_slot=1))
    actor = Principal(ADMIN_ID, "admin", "Synthetic Administrator")

    def fail_append(_self, _event):
        raise OSError("synthetic-audit-sink-failure")

    monkeypatch.setattr(FakeAuditRepository, "append", fail_append)
    caplog.set_level(logging.WARNING)
    service = _service(storage, FakeAuthAdmin())
    for changes, version, expected_code in (
        (UserChanges(role="operator"), 1, "last_admin"),
        (UserChanges(is_active=False), 1, "last_admin"),
        (UserChanges(display_name="Changed"), 7, "version_conflict"),
    ):
        with pytest.raises(LifecycleError) as exc:
            service.patch(
                user_id=ADMIN_ID,
                expected_version=version,
                display_name=changes.display_name,
                role=changes.role,
                is_active=changes.is_active,
                actor=actor,
                request_id=None,
            )
        assert exc.value.code == expected_code
        assert exc.value.status_code == 409
    assert any(
        getattr(record, "event_code", None) == "account_audit.best_effort_write_failed"
        for record in caplog.records
    )
    assert "synthetic-audit-sink-failure" not in caplog.text
    with storage.read() as scope:
        assert scope.users.get(ADMIN_ID).role == "admin"
        assert scope.users.get(ADMIN_ID).version == 1


def test_admin_can_self_deactivate_when_another_active_admin_remains() -> None:
    second_admin_id, second_auth_id = UUID(int=2), UUID(int=12)
    storage = _storage(
        _record(ADMIN_ID, ADMIN_AUTH_ID, bootstrap_slot=1),
        _record(second_admin_id, second_auth_id, creator=ADMIN_ID),
    )
    service = _service(storage, FakeAuthAdmin())
    updated = service.patch(
        user_id=ADMIN_ID,
        expected_version=1,
        display_name=None,
        role=None,
        is_active=False,
        actor=Principal(ADMIN_ID, "admin", "Synthetic Administrator"),
        request_id=None,
    )
    assert not updated.is_active
    with storage.read() as scope:
        assert list(scope.users.active_admin_versions()) == [second_admin_id]


@pytest.mark.parametrize(
    ("fault", "expected_status", "expected_code"),
    [
        (ProviderFault("unavailable"), 503, "auth_provider_unavailable"),
        (ProviderFault("inconclusive"), 503, "auth_provider_unavailable"),
    ],
)
def test_provider_failure_is_best_effort_audited_without_partial_link(
    fault, expected_status, expected_code, caplog
) -> None:
    storage = _storage(_record(ADMIN_ID, ADMIN_AUTH_ID, bootstrap_slot=1))
    actor = Principal(ADMIN_ID, "admin", "Synthetic Administrator")
    auth_id = uuid4()
    provider = _provider(auth_id)
    provider.inject(fault)
    caplog.set_level(logging.DEBUG)

    with pytest.raises(LifecycleError) as exc:
        _service(storage, provider).link(
            auth_user_id=auth_id,
            expected_email="synthetic@example.test",
            display_name="Synthetic Sensitive Person",
            role="operator",
            actor=actor,
            request_id=None,
        )
    assert (exc.value.status_code, exc.value.code) == (expected_status, expected_code)
    assert any(
        getattr(record, "event_code", None) == "account_lifecycle.provider_lookup_failed"
        for record in caplog.records
    )
    assert storage.audit_events[-1].action == "user.link_failed"
    assert "synthetic@example.test" not in caplog.text
    assert "Synthetic Sensitive Person" not in repr(storage.audit_events)
    with storage.read() as scope:
        assert scope.users.by_auth_uid(auth_id) is None


@pytest.mark.parametrize(
    ("identity_fields", "expected_reason"),
    [
        ({"email_confirmed": False}, "email_unconfirmed"),
        ({"banned": True}, "banned"),
        ({"anonymous": True}, "anonymous"),
        ({"deleted": True}, "not_found"),
        ({"email_normalized": "other@example.test"}, "email_mismatch"),
    ],
)
def test_provider_eligibility_failures_never_link(identity_fields, expected_reason) -> None:
    storage = _storage(_record(ADMIN_ID, ADMIN_AUTH_ID, bootstrap_slot=1))
    actor = Principal(ADMIN_ID, "admin", "Synthetic Administrator")
    auth_id = uuid4()
    fields = {
        "auth_user_id": auth_id,
        "email_normalized": "synthetic@example.test",
        "email_confirmed": True,
        "banned": False,
        "anonymous": False,
    }
    fields.update(identity_fields)
    provider = FakeAuthAdmin((ProviderIdentity(**fields),))
    with pytest.raises(LifecycleError) as exc:
        _service(storage, provider).link(
            auth_user_id=auth_id,
            expected_email="synthetic@example.test",
            display_name="Synthetic Candidate",
            role="evaluator",
            actor=actor,
            request_id=None,
        )
    assert exc.value.code == "identity_verification_failed"
    assert exc.value.details == {"reason": expected_reason}
    with storage.read() as scope:
        assert scope.users.by_auth_uid(auth_id) is None


def test_lost_commit_ack_retry_returns_current_user_without_duplicate_audit(monkeypatch) -> None:
    storage = _storage(_record(ADMIN_ID, ADMIN_AUTH_ID, bootstrap_slot=1))
    actor = Principal(ADMIN_ID, "admin", "Synthetic Administrator")
    auth_id = uuid4()
    service = _service(storage, _provider(auth_id))
    original_commit = FakeUnitOfWork.commit
    lost_ack = True

    def commit_then_lose_ack(scope):
        nonlocal lost_ack
        original_commit(scope)
        if lost_ack:
            lost_ack = False
            raise TimeoutError("synthetic commit acknowledgement lost")

    monkeypatch.setattr(FakeUnitOfWork, "commit", commit_then_lose_ack)
    with pytest.raises(TimeoutError):
        service.link(
            auth_user_id=auth_id,
            expected_email="synthetic@example.test",
            display_name="Retry User",
            role="researcher",
            actor=actor,
            request_id=None,
        )
    first_event_count = len(storage.audit_events)
    user, replayed = service.link(
        auth_user_id=auth_id,
        expected_email="synthetic@example.test",
        display_name="Retry User",
        role="researcher",
        actor=actor,
        request_id=None,
    )
    assert replayed is True
    assert user.version == 1
    assert len(storage.audit_events) == first_event_count


def test_link_retry_requires_provider_to_remain_verified_and_same_creator() -> None:
    storage = _storage(_record(ADMIN_ID, ADMIN_AUTH_ID, bootstrap_slot=1))
    actor = Principal(ADMIN_ID, "admin", "Synthetic Administrator")
    auth_id = uuid4()
    provider = _provider(auth_id)
    service = _service(storage, provider)
    user, _ = service.link(
        auth_user_id=auth_id,
        expected_email="synthetic@example.test",
        display_name="Retry User",
        role="researcher",
        actor=actor,
        request_id=None,
    )
    provider.inject(ProviderFault("unavailable"))
    with pytest.raises(LifecycleError) as exc:
        service.link(
            auth_user_id=auth_id,
            expected_email="synthetic@example.test",
            display_name="Retry User",
            role="researcher",
            actor=actor,
            request_id=None,
        )
    assert exc.value.code == "auth_provider_unavailable"
    assert user.id is not None


def test_bootstrap_is_permanent_and_concurrent_runs_converge() -> None:
    storage = _storage()
    provider = _provider(ADMIN_AUTH_ID)

    def run():
        try:
            return bootstrap_admin(
                storage,
                provider,
                auth_user_id=ADMIN_AUTH_ID,
                expected_email="synthetic@example.test",
                display_name="Synthetic Bootstrap",
                authorization_ref="OPS-BOOT-001",
            )
        except AdminOperationError as exc:
            return exc.code

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda _index: run(), range(2)))
    assert sum(isinstance(value, UUID) for value in outcomes) == 1
    assert outcomes.count("bootstrap_already_used") == 1
    with storage.read() as scope:
        assert scope.users.bootstrap_exists()
        assert len(scope.users.active_admin_versions()) == 1
    assert [event.action for event in storage.audit_events].count("system.bootstrap_admin") == 1
    assert "synthetic@example.test" not in repr(storage.audit_events)


def test_break_glass_link_new_requires_confirmation_and_commits_one_active_admin() -> None:
    storage = _storage()
    auth_id = UUID(int=77)
    provider = _provider(auth_id, email="recovery@example.test")
    with pytest.raises(AdminOperationError, match="confirmation_required"):
        recover_admin(
            storage,
            provider,
            action="link-new",
            auth_user_id=auth_id,
            expected_email="recovery@example.test",
            display_name="Recovery Admin",
            authorization_ref="OPS-REC-002",
        )
    recovered_id = recover_admin(
        storage,
        provider,
        action="link-new",
        auth_user_id=auth_id,
        expected_email="recovery@example.test",
        display_name="Recovery Admin",
        authorization_ref="OPS-REC-002",
        confirmation=True,
    )
    with storage.read() as scope:
        recovered = scope.users.get(recovered_id)
        assert recovered and recovered.is_active and recovered.role == "admin"
        assert recovered.creation_source == "recovery" and recovered.created_by_user_id is None
        assert len(scope.users.active_admin_versions()) == 1
    assert [event.action for event in storage.audit_events] == ["system.admin_recovered"]
    assert "recovery@example.test" not in repr(storage.audit_events)


def test_break_glass_refuses_while_any_active_admin_provider_identity_is_usable() -> None:
    storage = _storage(_record(ADMIN_ID, ADMIN_AUTH_ID, bootstrap_slot=1))
    provider = _provider(ADMIN_AUTH_ID)
    with pytest.raises(AdminOperationError, match="active_admin_usable"):
        recover_admin(
            storage,
            provider,
            action="link-new",
            auth_user_id=UUID(int=88),
            expected_email="other@example.test",
            display_name="Recovery Admin",
            authorization_ref="OPS-REC-003",
            confirmation=True,
        )


def test_concurrent_break_glass_recovery_rechecks_snapshot_under_guard() -> None:
    first_id, second_id = UUID(int=21), UUID(int=22)
    first_auth, second_auth = UUID(int=31), UUID(int=32)
    storage = _storage(
        _record(first_id, first_auth, role="researcher", source="recovery"),
        _record(second_id, second_auth, role="researcher", source="recovery"),
    )
    provider = FakeAuthAdmin(
        (
            ProviderIdentity(first_auth, "first@example.test", True, False, False),
            ProviderIdentity(second_auth, "second@example.test", True, False, False),
        )
    )
    barrier = Barrier(2)
    original_get = provider.get_user

    def synchronized_get(auth_user_id):
        result = original_get(auth_user_id)
        barrier.wait(timeout=5)
        return result

    provider.get_user = synchronized_get  # type: ignore[method-assign]

    def recover(target_id: UUID):
        try:
            return recover_admin(
                storage,
                provider,
                action="promote",
                target_user_id=target_id,
                authorization_ref="OPS-REC-001",
                confirmation=True,
            )
        except AdminOperationError as exc:
            return exc.code

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(recover, (first_id, second_id)))
    assert sum(isinstance(value, UUID) for value in outcomes) == 1
    assert outcomes.count("recovery_snapshot_changed") == 1
    with storage.read() as scope:
        assert len(scope.users.active_admin_versions()) == 1


def test_inactive_or_uncommitted_mapping_never_appears_as_linked_user() -> None:
    storage = _storage(_record(ADMIN_ID, ADMIN_AUTH_ID, bootstrap_slot=1))
    auth_id = uuid4()
    with storage.write() as scope:
        scope.acquire_admin_guard()
        scope.users.insert(_record(UUID(int=44), auth_id, role="researcher", source="recovery"))
        # The scope exits without commit.
    with storage.read() as scope:
        assert scope.users.by_auth_uid(auth_id) is None


def test_users_routes_cover_link_list_get_patch_and_safe_validation() -> None:
    storage = _storage(_record(ADMIN_ID, ADMIN_AUTH_ID, bootstrap_slot=1))
    provider = _provider(UUID(int=55))
    service = _service(storage, provider)
    app = create_app(Settings(_env_file=None, env="test", database_url="sqlite:///:memory:"))

    from app.routers.v1.users import (
        get_account_service,
        get_admin_principal,
    )

    app.dependency_overrides[get_account_service] = lambda: service
    app.dependency_overrides[get_admin_principal] = lambda: Principal(
        ADMIN_ID, "admin", "Synthetic Administrator"
    )
    with TestClient(app) as client:
        linked_response = client.post(
            "/v1/users",
            json={
                "auth_user_id": str(UUID(int=55)),
                "expected_email": "synthetic@example.test",
                "display_name": "Synthetic Route User",
                "role": "operator",
            },
        )
        assert linked_response.status_code == 201
        assert linked_response.headers["location"].startswith("/v1/users/")
        user = linked_response.json()["user"]
        assert user["created_at"].endswith("Z")
        assert "auth_user_id" not in user and "email" not in user
        user_id = user["id"]
        replay = client.post(
            "/v1/users",
            json={
                "auth_user_id": str(UUID(int=55)),
                "expected_email": "synthetic@example.test",
                "display_name": "Synthetic Route User",
                "role": "operator",
            },
        )
        assert replay.status_code == 200
        assert replay.json()["user"]["id"] == user_id

        page = client.get("/v1/users?limit=1")
        assert page.status_code == 200
        assert page.json()["items"][0]["id"] == str(ADMIN_ID)
        next_cursor = page.json()["next_after"]
        assert next_cursor
        second_page = client.get(f"/v1/users?after={next_cursor}")
        assert second_page.status_code == 200
        assert second_page.json()["items"][0]["id"] == user_id

        current = client.get(f"/v1/users/{user_id}")
        assert current.status_code == 200
        patched = client.patch(
            f"/v1/users/{user_id}", json={"expected_version": 1, "is_active": False}
        )
        assert patched.status_code == 200
        assert patched.json()["is_active"] is False
        assert patched.json()["deactivated_at"].endswith("Z")
        stale = client.patch(
            f"/v1/users/{user_id}", json={"expected_version": 1, "role": "researcher"}
        )
        assert stale.status_code == 409
        assert stale.json()["error"] == "version_conflict"

        bad_cursor = client.get("/v1/users?after=SECRET-SYNTHETIC-CURSOR")
        assert bad_cursor.status_code == 422
        assert "SECRET-SYNTHETIC-CURSOR" not in bad_cursor.text

        bad_body = client.post(
            "/v1/users",
            json={
                "auth_user_id": str(UUID(int=99)),
                "expected_email": "SECRET-SYNTHETIC-EMAIL",
                "display_name": "SECRET-SYNTHETIC-NAME",
                "role": "admin",
                "secret_token": "SECRET-SYNTHETIC-TOKEN",
            },
        )
        assert bad_body.status_code == 422
        assert "SECRET-SYNTHETIC" not in bad_body.text

        app.dependency_overrides.pop(get_admin_principal)
        app.dependency_overrides[get_principal] = lambda: Principal(
            UUID(int=101), "researcher", "Synthetic Researcher"
        )
        forbidden = client.get("/v1/users")
        assert forbidden.status_code == 403
        assert forbidden.json()["error"] == "forbidden"
        assert forbidden.json()["message"] == "This action is not permitted."


def test_cursor_rejects_bad_data_without_echoing_supplied_value() -> None:
    from app.services.account_lifecycle import decode_cursor

    with pytest.raises(ValueError, match="Invalid pagination cursor"):
        decode_cursor("SECRET-SYNTHETIC-CURSOR")


def test_provider_lookup_exception_diagnostic_is_fixed_and_preserves_503(caplog) -> None:
    class SensitiveProviderFailure:
        issuer = "https://issuer.test/auth/v1"

        def get_user(self, _auth_user_id):
            raise RuntimeError("SECRET-PROVIDER-PAYLOAD")

    storage = _storage(_record(ADMIN_ID, ADMIN_AUTH_ID, bootstrap_slot=1))
    caplog.set_level(logging.WARNING)
    with pytest.raises(LifecycleError) as exc:
        _service(storage, SensitiveProviderFailure()).link(
            auth_user_id=uuid4(),
            expected_email="synthetic@example.test",
            display_name="Synthetic User",
            role="operator",
            actor=Principal(ADMIN_ID, "admin", "Synthetic Administrator"),
            request_id=None,
        )
    assert exc.value.status_code == 503
    assert any(
        getattr(record, "event_code", None) == "account_lifecycle.provider_lookup_failed"
        for record in caplog.records
    )
    assert "SECRET-PROVIDER-PAYLOAD" not in caplog.text


@pytest.mark.parametrize("entrypoint", ["bootstrap", "recovery"])
def test_admin_clis_reject_mismatched_provider_issuer_before_lookup_or_write(
    entrypoint, monkeypatch
) -> None:
    from scripts import _account_cli
    from scripts import bootstrap_admin as bootstrap_cli
    from scripts import recover_admin as recover_cli

    class Provider:
        issuer = "https://different.test/auth/v1"

        def __init__(self):
            self.calls = []

        def get_user(self, auth_user_id):
            self.calls.append(auth_user_id)
            raise AssertionError("Provider lookup must not run before issuer validation.")

    provider = Provider()
    settings = SimpleNamespace(
        database_url=SecretStr("sqlite:///:memory:"),
        auth_issuer="https://issuer.test/auth/v1",
    )
    monkeypatch.setattr(_account_cli, "Settings", lambda: settings)
    monkeypatch.setattr(
        _account_cli.importlib,
        "import_module",
        lambda _name: SimpleNamespace(build=lambda: provider),
    )
    monkeypatch.setattr(
        _account_cli,
        "create_db_engine",
        lambda _url: pytest.fail("No database engine should be created."),
    )
    common = [entrypoint, "--provider-factory", "fake:build"]
    if entrypoint == "bootstrap":
        monkeypatch.setattr(
            sys,
            "argv",
            common
            + [
                "--auth-user-id",
                str(uuid4()),
                "--expected-email",
                "synthetic@example.test",
                "--display-name",
                "Synthetic Admin",
                "--authorization-ref",
                "OPS-001",
            ],
        )
        main = bootstrap_cli.main
    else:
        monkeypatch.setattr(
            sys,
            "argv",
            common
            + ["--promote", "--target-user-id", str(uuid4()), "--authorization-ref", "OPS-001"],
        )
        monkeypatch.setattr("builtins.input", lambda _prompt: "RECOVER")
        main = recover_cli.main
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 1
    assert provider.calls == []


@pytest.mark.parametrize(
    "query",
    ["host=https%3A%2F%2Fexample.com", "hostaddr=203.0.113.7"],
)
def test_account_cli_rejects_libpq_endpoint_overrides_without_network(query, monkeypatch) -> None:
    from scripts import _account_cli, local_postgres

    for name in (
        "PGHOST",
        "PGHOSTADDR",
        "PGPORT",
        "PGDATABASE",
        "PGSERVICE",
        "PGSERVICEFILE",
        "PGSYSCONFDIR",
        "PGOPTIONS",
        "PGTARGETSESSIONATTRS",
        "PGLOADBALANCEHOSTS",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(
        _account_cli,
        "Settings",
        lambda: SimpleNamespace(
            database_url=SecretStr(
                f"postgresql+psycopg://local:synthetic@localhost:5432/grainvision?{query}"
            ),
            auth_issuer="https://issuer.test/auth/v1",
        ),
    )
    monkeypatch.setattr(_account_cli, "create_db_engine", lambda _url: pytest.fail("network"))
    monkeypatch.setattr(
        local_postgres.socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: pytest.fail("endpoint override validation must precede DNS"),
    )
    monkeypatch.setattr(
        _account_cli.importlib,
        "import_module",
        lambda _name: pytest.fail("provider resolution must follow endpoint validation"),
    )
    with pytest.raises(ValueError, match="loopback PostgreSQL"):
        _account_cli.local_dependencies("fake:build")
