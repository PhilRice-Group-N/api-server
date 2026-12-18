"""Pending provider accounts (022 §11.10, proposed) on SQLite and PostgreSQL 17."""

from __future__ import annotations

import logging
import os
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.config import Settings
from app.domain.identity_contract import (
    ProviderIdentity,
    ProviderIdentitySummary,
    StorageUnavailable,
)
from app.main import create_app
from app.models.identity import AuditEvent
from app.repositories.identity import SqlUserRepository
from scripts.account_admin import bootstrap_admin
from tests.test_auth_verifier import mint
from tests.test_m1_integration import ISSUER, _runtime_db_url

BASE = datetime(2026, 12, 4, 8, 0, 0, tzinfo=UTC)


@pytest.fixture(autouse=True)
def _require_explicit_postgres(request: pytest.FixtureRequest) -> None:
    if (
        request.node.get_closest_marker("postgres")
        and "GV_TEST_POSTGRES_ADMIN_URL" not in os.environ
    ):
        pytest.skip("Set GV_TEST_POSTGRES_ADMIN_URL to run M1 PostgreSQL acceptance tests.")


def summary(
    n: int,
    *,
    uid: UUID | None = None,
    provider: str = "email",
    confirmed: bool = True,
    banned: bool = False,
    anonymous: bool = False,
    deleted: bool = False,
    created_at: datetime | None = None,
) -> ProviderIdentitySummary:
    return ProviderIdentitySummary(
        auth_user_id=uid or uuid4(),
        email=f"pending.{n}.secret@example.invalid",
        provider=provider,
        created_at=created_at or BASE + timedelta(minutes=n),
        email_confirmed=confirmed,
        banned=banned,
        anonymous=anonymous,
        deleted=deleted,
    )


@pytest.fixture
def env(migrated_db_url: str):
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    admin_sub, operator_sub = uuid4(), uuid4()
    with _runtime_db_url(migrated_db_url) as (runtime_url, _):
        app = create_app(
            Settings(
                _env_file=None,
                env="test",
                database_url=runtime_url,
                auth_issuer=ISSUER,
                auth_public_key=pem,
                sole_admin_auth_user_id=admin_sub,
            )
        )
        provider = app.state.auth_admin
        provider.add(
            ProviderIdentity(admin_sub, "admin.secret@example.invalid", True, False, False)
        )
        provider.add(
            ProviderIdentity(operator_sub, "op.secret@example.invalid", True, False, False)
        )
        bootstrap_admin(
            app.state.identity_uow_factory,
            provider,
            auth_user_id=admin_sub,
            expected_email="admin.secret@example.invalid",
            display_name="Admin",
            authorization_ref="OPS-PENDING",
        )

        def token(sub: UUID) -> dict[str, str]:
            return {"Authorization": f"Bearer {mint(key, alg='ES256', claims={'sub': str(sub)})}"}

        with TestClient(app, raise_server_exceptions=False) as client:
            admin_headers = token(admin_sub)
            link = client.post(
                "/v1/users",
                headers=admin_headers,
                json={
                    "auth_user_id": str(operator_sub),
                    "expected_email": "op.secret@example.invalid",
                    "display_name": "Operator",
                    "role": "operator",
                },
            )
            assert link.status_code == 201
            provider.set_listing(())
            yield SimpleNamespace(
                app=app,
                client=client,
                provider=provider,
                token=token,
                admin=admin_headers,
                operator=token(operator_sub),
                admin_sub=admin_sub,
                operator_sub=operator_sub,
            )


def listing(env, *items: ProviderIdentitySummary) -> None:
    env.provider.set_listing(tuple(items))
    env.provider.list_calls.clear()


def get(env, query: str = "", headers=None):
    return env.client.get(
        f"/v1/pending-accounts{query}", headers=headers if headers is not None else env.admin
    )


def link(env, uid: UUID, n: int, role: str = "researcher"):
    return env.client.post(
        "/v1/users",
        headers=env.admin,
        json={
            "auth_user_id": str(uid),
            "expected_email": f"pending.{n}.secret@example.invalid",
            "display_name": f"Linked {n}",
            "role": role,
        },
    )


def audit_actions(env) -> list[tuple[str, str]]:
    with env.app.state.db_engine.connect() as conn:
        rows = conn.execute(select(AuditEvent.action, AuditEvent.outcome)).all()
    return [(a, o) for a, o in rows]


def assert_provider_503(response) -> None:
    assert response.status_code == 503
    assert response.headers["Retry-After"] == "30"
    body = response.json()
    assert body["error"] == "auth_provider_unavailable"
    assert body["details"] == {}
    assert "items" not in body


def test_membership_exclusions_and_dto_shape(env, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    linked_active, linked_inactive = uuid4(), uuid4()
    keep_email, keep_google = summary(1), summary(2, provider="google")
    listing(
        env,
        keep_email,
        keep_google,
        summary(3, confirmed=False),
        summary(4, anonymous=True),
        summary(5, banned=True),
        summary(6, deleted=True),
        summary(7, provider="github"),
        summary(8, provider="phone"),
        summary(9, uid=linked_active),
        summary(10, uid=linked_inactive),
    )
    assert link(env, linked_active, 9).status_code == 201
    inactive = link(env, linked_inactive, 10)
    assert inactive.status_code == 201
    patched = env.client.patch(
        f"/v1/users/{inactive.json()['user']['id']}",
        headers=env.admin,
        json={"expected_version": 1, "is_active": False},
    )
    assert patched.status_code == 200
    before = audit_actions(env)

    response = get(env)
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    body = response.json()
    assert set(body) == {"items", "next_after"}
    assert body["next_after"] is None
    assert [item["auth_user_id"] for item in body["items"]] == [
        str(keep_email.auth_user_id),
        str(keep_google.auth_user_id),
    ]
    for item in body["items"]:
        assert set(item) == {"auth_user_id", "email", "provider", "created_at"}
    assert body["items"][0]["provider"] == "email"
    assert body["items"][1]["provider"] == "google"
    assert body["items"][0]["created_at"] == "2026-12-04T08:01:00.000000Z"
    assert audit_actions(env) == before  # no audit on success

    messages = " ".join(record.getMessage() for record in caplog.records)
    for record in caplog.records:
        messages += " " + str(record.__dict__)
    assert "secret@example.invalid" not in messages
    assert str(keep_email.auth_user_id) not in messages


def test_ordering_ties_and_pagination_with_link_between_pages(env) -> None:
    ids = sorted(uuid4() for _ in range(2))
    same = BASE + timedelta(hours=1)
    tie_high = summary(1, uid=ids[1], created_at=same)
    tie_low = summary(2, uid=ids[0], created_at=same)
    early = summary(3, created_at=BASE)
    late = [summary(10 + i, created_at=BASE + timedelta(hours=2, minutes=i)) for i in range(3)]
    # Provider order is deliberately scrambled.
    listing(env, late[2], tie_high, early, late[0], tie_low, late[1])

    first = get(env, "?limit=2").json()
    assert [i["auth_user_id"] for i in first["items"]] == [
        str(early.auth_user_id),
        str(tie_low.auth_user_id),
    ]
    assert first["next_after"] is not None

    # A link between pages makes that identity drop out; a new registration appears later.
    assert link(env, tie_high.auth_user_id, 1).status_code == 201
    newest = summary(99, created_at=BASE + timedelta(days=1))
    listing(env, late[2], tie_high, early, late[0], tie_low, late[1], newest)
    seen = [i["auth_user_id"] for i in first["items"]]
    cursor = first["next_after"]
    while cursor is not None:
        page = get(env, f"?limit=2&after={cursor}").json()
        seen += [i["auth_user_id"] for i in page["items"]]
        cursor = page["next_after"]
    assert str(tie_high.auth_user_id) not in seen
    assert len(seen) == len(set(seen))
    assert seen == [
        str(x.auth_user_id) for x in (early, tie_low, late[0], late[1], late[2], newest)
    ]

    last = get(env, f"?limit=100&after={first['next_after']}").json()
    assert last["next_after"] is None
    # Exactly full last page has no cursor.
    exact = get(env, "?limit=6").json()
    assert exact["next_after"] is None and len(exact["items"]) == 6


@pytest.mark.parametrize(
    "query",
    ["?limit=0", "?limit=101", "?limit=abc", "?limit=-1", "?after=not-a-cursor", "?after=%21%21"],
)
def test_validation_422_for_admin(env, query: str) -> None:
    listing(env, summary(1))
    response = get(env, query)
    assert response.status_code == 422
    body = response.json()
    assert body["error"] == "validation_error"
    assert body["details"]["errors"]
    assert env.provider.list_calls == []


def test_limit_bounds_are_accepted(env) -> None:
    listing(env, summary(1))
    assert get(env, "?limit=1").status_code == 200
    assert get(env, "?limit=100").status_code == 200


@pytest.mark.parametrize("query", ["", "?limit=0", "?after=garbage", "?limit=zzz"])
def test_non_admin_gets_403_with_zero_provider_calls(env, query: str) -> None:
    listing(env, summary(1))
    response = get(env, query, headers=env.operator)
    assert response.status_code == 403
    assert response.json()["error"] == "forbidden"
    assert response.json()["details"] == {}
    assert env.provider.list_calls == []
    assert ("authz.forbidden", "denied") in audit_actions(env)


def test_unauthenticated_and_unprovisioned_never_reach_provider(env) -> None:
    listing(env, summary(1))
    assert get(env, headers={}).status_code == 401
    stranger = env.token(uuid4())
    response = get(env, headers=stranger)
    assert response.status_code == 403
    assert response.json()["error"] == "account_not_provisioned"
    assert env.provider.list_calls == []


def test_scan_bound_exactly_1000_succeeds_and_1001_fails_closed(env, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    items = [summary(i, created_at=BASE + timedelta(seconds=i)) for i in range(1000)]
    listing(env, *items)
    ok = get(env, "?limit=100")
    assert ok.status_code == 200
    assert len(ok.json()["items"]) == 100
    assert len(env.provider.list_calls) == 10

    listing(env, *items, summary(5000, created_at=BASE + timedelta(days=1)))
    over = get(env, "?limit=100")
    assert_provider_503(over)
    assert len(env.provider.list_calls) == 10
    assert any(
        getattr(record, "event_code", None) == "pending_scan_bound_exceeded"
        for record in caplog.records
    )
    assert "secret@example.invalid" not in " ".join(str(r.__dict__) for r in caplog.records)


def test_scan_bound_counts_oversized_pages_and_duplicates_by_identities_read(
    env, monkeypatch, caplog
) -> None:
    from app.domain.identity_contract import ProviderUserPage

    caplog.set_level(logging.DEBUG)
    # 10 pages x 101 items with has_more=False on the final page exceeds per_page / 1,000 bound.
    pages_101 = [
        tuple(
            summary(p * 200 + i, created_at=BASE + timedelta(seconds=p * 200 + i))
            for i in range(101)
        )
        for p in range(10)
    ]
    monkeypatch.setattr(
        env.provider,
        "list_users",
        lambda page, _per_page: ProviderUserPage("listed", pages_101[page - 1], page < 10),
    )
    over_page = get(env)
    assert_provider_503(over_page)
    assert any(
        getattr(record, "event_code", None) == "pending_scan_bound_exceeded"
        for record in caplog.records
    )

    # Duplicate identities still count toward the 1,000 identities-read bound.
    caplog.clear()
    dup = summary(1)
    monkeypatch.setattr(
        env.provider,
        "list_users",
        lambda _page, _per_page: ProviderUserPage("listed", (dup,) * 100, True),
    )
    dup_over = get(env)
    assert_provider_503(dup_over)
    assert any(
        getattr(record, "event_code", None) == "pending_scan_bound_exceeded"
        and getattr(record, "read_count", None) == 1000
        for record in caplog.records
    )
    assert "secret@example.invalid" not in " ".join(str(r.__dict__) for r in caplog.records)
    assert str(dup.auth_user_id) not in " ".join(str(r.__dict__) for r in caplog.records)


@pytest.mark.parametrize("fault", ["timeout", "unavailable"])
@pytest.mark.parametrize("failing_call", [0, 1])
def test_provider_failure_is_503_without_partial_page(env, fault: str, failing_call: int) -> None:
    listing(env, *(summary(i, created_at=BASE + timedelta(seconds=i)) for i in range(150)))
    env.provider.inject_list_faults(*(["ok"] * failing_call), fault)
    response = get(env)
    assert_provider_503(response)
    assert "secret@example.invalid" not in response.text


def test_provider_missing_field_in_listed_identity_is_503(env, monkeypatch) -> None:
    from app.domain.identity_contract import ProviderUserPage

    valid_item = summary(1)
    missing_email = summary(2)
    object.__setattr__(missing_email, "email", "")
    monkeypatch.setattr(
        env.provider,
        "list_users",
        lambda _page, _per_page: ProviderUserPage("listed", (valid_item, missing_email), False),
    )
    response = get(env)
    assert_provider_503(response)
    assert "secret@example.invalid" not in response.text


def test_provider_none_or_malformed_page_object_is_503(env, monkeypatch) -> None:
    from app.domain.identity_contract import ProviderUserPage

    overlong_email = summary(1)
    object.__setattr__(overlong_email, "email", "x" * 255)
    malformed_pages = (
        None,
        {"outcome": "listed", "identities": (), "has_more": False},
        ProviderUserPage("listed", None, False),  # type: ignore[arg-type]
        ProviderUserPage("listed", [summary(1)], False),  # type: ignore[arg-type]
        ProviderUserPage("listed", (summary(1),), "yes"),  # type: ignore[arg-type]
        ProviderUserPage("listed", ("not-a-summary",), False),  # type: ignore[arg-type]
        ProviderUserPage("listed", (overlong_email,), False),
    )
    for bad_page in malformed_pages:
        monkeypatch.setattr(env.provider, "list_users", lambda _page, _per_page, b=bad_page: b)
        response = get(env)
        assert_provider_503(response)
        assert set(response.json()) == {"error", "message", "request_id", "details"}
        assert "secret@example.invalid" not in response.text


def test_database_failure_is_503_database_unavailable(env, monkeypatch) -> None:
    listing(env, summary(1))

    def boom(self, uids):
        raise StorageUnavailable

    monkeypatch.setattr(SqlUserRepository, "linked_auth_uids", boom)
    response = get(env)
    assert response.status_code == 503
    assert response.json()["error"] == "database_unavailable"
    assert "items" not in response.json()


def test_end_to_end_unprovisioned_to_linked_to_deactivated(env) -> None:
    sub = uuid4()
    me_headers = env.token(sub)
    identity = summary(1, uid=sub)
    env.provider.add(ProviderIdentity(sub, "pending.1.secret@example.invalid", True, False, False))
    listing(env, identity)

    denied = env.client.get("/v1/auth/me", headers=me_headers)
    assert denied.status_code == 403
    assert denied.json()["error"] == "account_not_provisioned"

    assert [i["auth_user_id"] for i in get(env).json()["items"]] == [str(sub)]

    created = link(env, sub, 1, role="evaluator")
    assert created.status_code == 201
    me = env.client.get("/v1/auth/me", headers=me_headers)
    assert me.status_code == 200
    assert me.json()["role"] == "evaluator"
    assert get(env).json()["items"] == []

    user = created.json()["user"]
    deactivated = env.client.patch(
        f"/v1/users/{user['id']}",
        headers=env.admin,
        json={"expected_version": user["version"], "is_active": False},
    )
    assert deactivated.status_code == 200
    again = env.client.get("/v1/auth/me", headers=me_headers)
    assert again.status_code == 403
    assert again.json()["error"] == "account_inactive"
    assert get(env).json()["items"] == []


def test_real_adapter_pending_200_and_id7_dual_provider_linking(env, caplog) -> None:
    import json

    from pydantic import SecretStr

    from app.integrations.supabase_auth_admin import SupabaseAuthAdmin

    secret = "sb_secret_" + "route_test_key_never_logged"
    uid_email = uuid4()
    uid_google = uuid4()
    shared_email = "shared.id7@example.invalid"

    def _sb_user(uid: UUID, provider: str) -> dict[str, object]:
        return {
            "id": str(uid),
            "email": shared_email,
            "email_confirmed_at": "2026-12-01T00:00:00Z",
            "banned_until": None,
            "deleted_at": None,
            "is_anonymous": False,
            "created_at": "2026-12-01T00:00:00Z",
            "app_metadata": {"provider": provider},
        }

    def transport(method, url, headers, timeout):
        if "/admin/users?" in url:
            body = json.dumps(
                {"users": [_sb_user(uid_email, "email"), _sb_user(uid_google, "google")]}
            ).encode("utf-8")
            return 200, {}, body
        if url.endswith(f"/{uid_email}"):
            return 200, {}, json.dumps(_sb_user(uid_email, "email")).encode("utf-8")
        return 404, {}, b"{}"

    caplog.set_level(logging.DEBUG)
    env.app.state.auth_admin = SupabaseAuthAdmin(
        supabase_url="https://example.supabase.co",
        secret_key=SecretStr(secret),
        timeout=5.0,
        transport=transport,
    )

    resp = get(env)
    assert resp.status_code == 200
    assert resp.headers["Cache-Control"] == "no-store"
    items = resp.json()["items"]
    assert len(items) == 2
    assert {tuple(item.keys()) for item in items} == {
        ("auth_user_id", "email", "provider", "created_at")
    }
    assert {item["provider"] for item in items} == {"email", "google"}

    link_resp = env.client.post(
        "/v1/users",
        headers=env.admin,
        json={
            "auth_user_id": str(uid_email),
            "expected_email": shared_email,
            "display_name": "Shared Email User",
            "role": "researcher",
        },
    )
    assert link_resp.status_code == 201

    resp_after = get(env)
    assert resp_after.status_code == 200
    remaining = resp_after.json()["items"]
    assert [item["auth_user_id"] for item in remaining] == [str(uid_google)]
    assert remaining[0]["provider"] == "google"
    assert secret not in resp.text
    assert secret not in resp_after.text
    assert secret not in caplog.text


@pytest.mark.parametrize("status", [401, 500])
def test_real_adapter_pending_503_on_provider_error(env, status: int, caplog) -> None:
    from pydantic import SecretStr

    from app.integrations.supabase_auth_admin import SupabaseAuthAdmin

    secret = "sb_secret_" + "route_error_key_never_logged"
    caplog.set_level(logging.WARNING)
    env.app.state.auth_admin = SupabaseAuthAdmin(
        supabase_url="https://example.supabase.co",
        secret_key=SecretStr(secret),
        timeout=5.0,
        transport=lambda *_: (status, {}, b"error"),
    )
    resp = get(env)
    assert_provider_503(resp)
    assert secret not in resp.text
    assert secret not in caplog.text


def test_real_adapter_link_422_reasons_and_503_timeout(env, caplog) -> None:
    import json

    from pydantic import SecretStr

    from app.integrations.supabase_auth_admin import SupabaseAuthAdmin

    secret = "sb_secret_" + "link_test_key_never_logged"
    caplog.set_level(logging.WARNING)

    scenarios: list[tuple[str, object]] = [
        ("absent", (404, {}, b"{}")),
        ("unconfirmed", {"email_confirmed_at": None}),
        ("banned", {"banned_until": "2099-01-01T00:00:00Z"}),
        ("deleted", {"deleted_at": "2026-12-01T00:00:00Z"}),
        ("anonymous", {"is_anonymous": True}),
    ]

    for reason_case, override in scenarios:
        uid = uuid4()
        if isinstance(override, tuple):
            transport = lambda *_, resp=override: resp  # noqa: E731
        else:
            payload = {
                "id": str(uid),
                "email": "candidate@example.invalid",
                "email_confirmed_at": "2026-12-01T00:00:00Z",
                "banned_until": None,
                "deleted_at": None,
                "is_anonymous": False,
                "created_at": "2026-12-01T00:00:00Z",
                "app_metadata": {"provider": "email"},
            }
            payload.update(override)  # type: ignore[arg-type]
            encoded = json.dumps(payload).encode("utf-8")
            transport = lambda *_, body=encoded: (200, {}, body)  # noqa: E731

        env.app.state.auth_admin = SupabaseAuthAdmin(
            supabase_url="https://example.supabase.co",
            secret_key=SecretStr(secret),
            timeout=5.0,
            transport=transport,
        )
        resp = env.client.post(
            "/v1/users",
            headers=env.admin,
            json={
                "auth_user_id": str(uid),
                "expected_email": "candidate@example.invalid",
                "display_name": "Candidate",
                "role": "researcher",
            },
        )
        assert resp.status_code == 422
        expected_reason = {
            "absent": "not_found",
            "deleted": "not_found",
            "unconfirmed": "email_unconfirmed",
        }.get(reason_case, reason_case)
        body = resp.json()
        assert body["error"] == "identity_verification_failed"
        assert body["details"] == {"reason": expected_reason}
        assert secret not in resp.text

    def timeout_transport(*_):
        raise TimeoutError("timed out")

    env.app.state.auth_admin = SupabaseAuthAdmin(
        supabase_url="https://example.supabase.co",
        secret_key=SecretStr(secret),
        timeout=5.0,
        transport=timeout_transport,
    )
    resp_503 = env.client.post(
        "/v1/users",
        headers=env.admin,
        json={
            "auth_user_id": str(uuid4()),
            "expected_email": "candidate@example.invalid",
            "display_name": "Candidate",
            "role": "researcher",
        },
    )
    assert_provider_503(resp_503)


@pytest.mark.parametrize(
    "case",
    ["401", "429", "500", "timeout", "malformed"],
)
def test_real_adapter_pending_503_cases(env, case: str) -> None:
    from pydantic import SecretStr

    from app.integrations.supabase_auth_admin import SupabaseAuthAdmin

    secret = "sb_secret_" + "route_503_test_key"
    if case == "timeout":

        def transport(*_):
            raise TimeoutError("timed out")
    elif case == "malformed":
        transport = lambda *_: (200, {}, b"not-json")  # noqa: E731
    else:
        status = int(case)
        transport = lambda *_, code=status: (code, {}, b"{}")  # noqa: E731

    env.app.state.auth_admin = SupabaseAuthAdmin(
        supabase_url="https://example.supabase.co",
        secret_key=SecretStr(secret),
        timeout=5.0,
        transport=transport,
    )
    resp = get(env)
    assert_provider_503(resp)


def test_real_adapter_pending_1000_read_bound(env) -> None:
    import json

    from pydantic import SecretStr

    from app.integrations.supabase_auth_admin import SupabaseAuthAdmin

    secret = "sb_secret_" + "route_bound_test_key"

    def transport(_method, _url, _headers, _timeout):
        users = [
            {
                "id": str(uuid4()),
                "email": f"u{i}@example.invalid",
                "email_confirmed_at": "2026-12-01T00:00:00Z",
                "banned_until": None,
                "deleted_at": None,
                "is_anonymous": False,
                "created_at": "2026-12-01T00:00:00Z",
                "app_metadata": {"provider": "email"},
            }
            for i in range(100)
        ]
        return (
            200,
            {"Link": '<https://example.supabase.co/auth/v1/admin/users?page=next>; rel="next"'},
            json.dumps({"users": users}).encode("utf-8"),
        )

    env.app.state.auth_admin = SupabaseAuthAdmin(
        supabase_url="https://example.supabase.co",
        secret_key=SecretStr(secret),
        timeout=5.0,
        transport=transport,
    )
    resp = get(env)
    assert_provider_503(resp)
