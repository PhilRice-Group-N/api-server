"""Unit tests for the read-only SupabaseAuthAdmin adapter."""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from urllib.error import HTTPError, URLError
from uuid import UUID, uuid4

import pytest
from pydantic import SecretStr

from app.integrations.supabase_auth_admin import SupabaseAuthAdmin

_SECRET = "sb_secret_" + "test_only_never_logged_12345"
_BASE_URL = "https://example.supabase.co"
_NOW = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)


def _user_payload(
    user_id: UUID,
    *,
    email: str | None = "Analyst@Example.com",
    email_confirmed_at: str | None = "2026-12-01T00:00:00Z",
    banned_until: str | None = None,
    deleted_at: str | None = None,
    is_anonymous: object = False,
    provider: str | None = "email",
    created_at: str | None = "2026-12-01T00:00:00+08:00",
) -> dict[str, object]:
    payload: dict[str, object] = {
        "id": str(user_id),
        "email_confirmed_at": email_confirmed_at,
        "banned_until": banned_until,
        "deleted_at": deleted_at,
        "is_anonymous": is_anonymous,
        "created_at": created_at,
        "app_metadata": {"provider": provider} if provider is not None else {},
    }
    if email is not None:
        payload["email"] = email
    return payload


def _make_adapter(transport, *, clock=None) -> SupabaseAuthAdmin:
    return SupabaseAuthAdmin(
        supabase_url=_BASE_URL,
        secret_key=SecretStr(_SECRET),
        timeout=5.0,
        transport=transport,
        clock=clock or (lambda: _NOW),
    )


def test_get_user_verified_and_request_headers() -> None:
    uid = uuid4()
    seen: list[tuple[str, str, Mapping[str, str], float]] = []

    def transport(method, url, headers, timeout):
        seen.append((method, url, headers, timeout))
        body = json.dumps(_user_payload(uid)).encode("utf-8")
        return 200, {}, body

    adapter = _make_adapter(transport)
    assert adapter.issuer == f"{_BASE_URL}/auth/v1"
    result = adapter.get_user(uid)

    assert result.outcome == "verified"
    assert result.identity is not None
    assert result.identity.auth_user_id == uid
    assert result.identity.email_normalized == "analyst@example.com"
    assert result.identity.email_confirmed is True
    assert result.identity.banned is False
    assert result.identity.deleted is False
    assert result.identity.anonymous is False

    assert len(seen) == 1
    method, url, headers, timeout = seen[0]
    assert method == "GET"
    assert url == f"{_BASE_URL}/auth/v1/admin/users/{uid}"
    assert timeout == 5.0
    assert headers == {"apikey": _SECRET, "Accept": "application/json"}
    assert "Authorization" not in headers


def test_get_user_absent_on_404() -> None:
    uid = uuid4()
    adapter = _make_adapter(lambda *_: (404, {}, b'{"message":"User not found"}'))
    result = adapter.get_user(uid)
    assert result.outcome == "absent"
    assert result.identity is None


@pytest.mark.parametrize(
    "payload_fn",
    [
        lambda uid: b"not-json",
        lambda uid: json.dumps(_user_payload(uuid4())).encode("utf-8"),
        lambda uid: json.dumps(
            {k: v for k, v in _user_payload(uid).items() if k != "is_anonymous"}
        ).encode("utf-8"),
        lambda uid: json.dumps(_user_payload(uid, banned_until="not-a-timestamp")).encode("utf-8"),
        lambda uid: json.dumps(_user_payload(uid, banned_until="2026-12-08T12:00:00")).encode(
            "utf-8"
        ),
    ],
)
def test_get_user_inconclusive_on_malformed_200(
    payload_fn, caplog: pytest.LogCaptureFixture
) -> None:
    uid = uuid4()
    caplog.set_level(logging.WARNING)
    adapter = _make_adapter(lambda *_: (200, {}, payload_fn(uid)))
    result = adapter.get_user(uid)
    assert result.outcome == "inconclusive"
    assert result.identity is None
    assert _SECRET not in caplog.text


@pytest.mark.parametrize("status", [401, 403, 429, 500, 502])
def test_get_user_unavailable_on_error_statuses(
    status: int, caplog: pytest.LogCaptureFixture
) -> None:
    uid = uuid4()
    caplog.set_level(logging.WARNING)
    adapter = _make_adapter(lambda *_: (status, {}, b"error"))
    result = adapter.get_user(uid)
    assert result.outcome == "unavailable"
    assert result.identity is None
    assert _SECRET not in caplog.text


@pytest.mark.parametrize(
    "exc",
    [
        TimeoutError("timed out"),
        URLError("connection refused"),
        HTTPError(f"{_BASE_URL}/auth/v1/admin/users", 302, "redirect", {}, None),  # type: ignore[arg-type]
    ],
)
def test_get_user_unavailable_on_transport_exceptions(
    exc: BaseException, caplog: pytest.LogCaptureFixture
) -> None:
    uid = uuid4()
    caplog.set_level(logging.WARNING)

    def transport(*_):
        raise exc

    adapter = _make_adapter(transport)
    result = adapter.get_user(uid)
    assert result.outcome == "unavailable"
    assert result.identity is None
    assert _SECRET not in caplog.text


def test_get_user_unavailable_on_oversize_body() -> None:
    uid = uuid4()
    adapter = _make_adapter(lambda *_: (200, {}, b"x" * (64 * 1024 + 1)))
    result = adapter.get_user(uid)
    assert result.outcome == "unavailable"


def test_get_user_eligibility_flags() -> None:
    uid = uuid4()
    past = (_NOW - timedelta(hours=1)).isoformat()
    future = (_NOW + timedelta(hours=1)).isoformat()

    past_ban = _make_adapter(
        lambda *_: (200, {}, json.dumps(_user_payload(uid, banned_until=past)).encode())
    )
    assert past_ban.get_user(uid).identity.banned is False  # type: ignore[union-attr]

    future_ban = _make_adapter(
        lambda *_: (200, {}, json.dumps(_user_payload(uid, banned_until=future)).encode())
    )
    assert future_ban.get_user(uid).identity.banned is True  # type: ignore[union-attr]

    deleted = _make_adapter(
        lambda *_: (
            200,
            {},
            json.dumps(_user_payload(uid, deleted_at="2026-12-01T00:00:00Z")).encode(),
        )
    )
    assert deleted.get_user(uid).identity.deleted is True  # type: ignore[union-attr]

    unconfirmed = _make_adapter(
        lambda *_: (200, {}, json.dumps(_user_payload(uid, email_confirmed_at=None)).encode())
    )
    assert unconfirmed.get_user(uid).identity.email_confirmed is False  # type: ignore[union-attr]


def test_list_users_pagination_and_email_less_omission() -> None:
    uid1, uid2, uid3 = uuid4(), uuid4(), uuid4()
    seen_urls: list[str] = []

    def transport(method, url, headers, timeout):
        seen_urls.append(url)
        body = json.dumps(
            {
                "users": [
                    _user_payload(uid1, email="a@example.com", provider="email"),
                    _user_payload(uid2, email=None, is_anonymous=True, provider="anonymous"),
                    _user_payload(uid3, email="b@example.com", provider="google"),
                ]
            }
        ).encode("utf-8")
        return 200, {"X-Total-Count": "10"}, body

    adapter = _make_adapter(transport)
    page = adapter.list_users(1, 3)
    assert seen_urls == [f"{_BASE_URL}/auth/v1/admin/users?page=1&per_page=3"]
    assert page.outcome == "listed"
    assert page.has_more is True
    assert [item.auth_user_id for item in page.identities] == [uid1, uid3]
    assert [item.provider for item in page.identities] == ["email", "google"]
    assert page.identities[0].created_at.utcoffset() == timedelta(0)


def test_list_users_has_more_variants() -> None:
    uid = uuid4()
    one_user = json.dumps({"users": [_user_payload(uid)]}).encode("utf-8")

    via_link = _make_adapter(
        lambda *_: (
            200,
            {"Link": f'<{_BASE_URL}/auth/v1/admin/users?page=2>; rel="next"'},
            one_user,
        )
    )
    assert via_link.list_users(1, 5).has_more is True

    full_page = _make_adapter(lambda *_: (200, {}, one_user))
    assert full_page.list_users(1, 1).has_more is True

    short_page = _make_adapter(lambda *_: (200, {}, one_user))
    assert short_page.list_users(1, 5).has_more is False


def test_list_users_fail_closed_and_validation() -> None:
    uid1, uid2 = uuid4(), uuid4()
    overflow = _make_adapter(
        lambda *_: (
            200,
            {},
            json.dumps({"users": [_user_payload(uid1), _user_payload(uid2)]}).encode(),
        )
    )
    assert overflow.list_users(1, 1).outcome == "unavailable"

    malformed = _make_adapter(
        lambda *_: (200, {}, json.dumps({"users": [_user_payload(uid1, provider=None)]}).encode())
    )
    assert malformed.list_users(1, 10).outcome == "unavailable"

    adapter = _make_adapter(lambda *_: (500, {}, b""))
    assert adapter.list_users(1, 10).outcome == "unavailable"

    with pytest.raises(ValueError):
        adapter.list_users(0, 10)
    with pytest.raises(ValueError):
        adapter.list_users(1, 0)
    with pytest.raises(ValueError):
        adapter.list_users(1, 1001)


def test_repr_excludes_secret() -> None:
    adapter = _make_adapter(lambda *_: (200, {}, b"{}"))
    assert _SECRET not in repr(adapter)
    assert f"SupabaseAuthAdmin(issuer='{_BASE_URL}/auth/v1')" == repr(adapter)


@pytest.mark.parametrize("field", ["email_confirmed_at", "deleted_at", "banned_until"])
@pytest.mark.parametrize("bad_value", ["", "not-a-date", "2026-12-01T00:00:00"])
def test_get_user_malformed_timestamps(field: str, bad_value: str) -> None:
    uid = uuid4()
    payload = _user_payload(uid)
    payload[field] = bad_value
    adapter = _make_adapter(lambda *_: (200, {}, json.dumps(payload).encode("utf-8")))
    assert adapter.get_user(uid).outcome == "inconclusive"


@pytest.mark.parametrize(
    "field", ["email_confirmed_at", "deleted_at", "banned_until", "created_at"]
)
@pytest.mark.parametrize("bad_value", ["", "not-a-date", "2026-12-01T00:00:00"])
def test_list_users_malformed_timestamps(field: str, bad_value: str) -> None:
    uid = uuid4()
    payload = _user_payload(uid)
    payload[field] = bad_value
    adapter = _make_adapter(lambda *_: (200, {}, json.dumps({"users": [payload]}).encode("utf-8")))
    assert adapter.list_users(1, 10).outcome == "unavailable"


def test_default_transport_enforces_get_read_cap() -> None:
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from pydantic import SecretStr

    from app.integrations.supabase_auth_admin import SupabaseAuthAdmin

    oversized = b'{"id":"' + (b"x" * (65 * 1024)) + b'"}'

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(oversized)))
            self.end_headers()
            try:
                self.wfile.write(oversized)
            except BrokenPipeError:
                pass

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        adapter = SupabaseAuthAdmin(
            supabase_url=f"http://127.0.0.1:{port}",
            secret_key=SecretStr(_SECRET),
            timeout=2.0,
        )
        assert adapter.get_user(uuid4()).outcome == "unavailable"
    finally:
        server.shutdown()
        server.server_close()


def test_list_users_transport_failure_redirect_oversize_and_malformed() -> None:
    from urllib.error import URLError

    def fail_transport(*_args: object) -> tuple[int, dict[str, str], bytes]:
        raise URLError("boom")

    assert _make_adapter(fail_transport).list_users(1, 10).outcome == "unavailable"
    redirect_adapter = _make_adapter(lambda *_: (302, {"Location": "https://evil.invalid"}, b""))
    assert redirect_adapter.list_users(1, 10).outcome == "unavailable"
    oversize_adapter = _make_adapter(lambda *_: (200, {}, b"x" * (4 * 1024 * 1024 + 1)))
    assert oversize_adapter.list_users(1, 10).outcome == "unavailable"
    bad_json_adapter = _make_adapter(lambda *_: (200, {}, b"not-json"))
    assert bad_json_adapter.list_users(1, 10).outcome == "unavailable"
    assert _make_adapter(lambda *_: (200, {}, b"[]")).list_users(1, 10).outcome == "unavailable"
    bad_users_adapter = _make_adapter(lambda *_: (200, {}, b'{"users": "not-a-list"}'))
    assert bad_users_adapter.list_users(1, 10).outcome == "unavailable"


def test_list_users_x_total_count_exact_multiple_terminates() -> None:
    uid = uuid4()
    body = json.dumps({"users": [_user_payload(uid)]}).encode("utf-8")
    adapter = _make_adapter(lambda *_: (200, {"X-Total-Count": "10"}, body))
    page = adapter.list_users(2, 5)
    assert page.outcome == "listed"
    assert page.has_more is False


def test_default_transport_passes_max_bytes_plus_one_to_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from pydantic import SecretStr

    from app.integrations.supabase_auth_admin import SupabaseAuthAdmin

    read_args: list[int | None] = []
    uid = uuid4()
    responses = [
        json.dumps(_user_payload(uid)).encode("utf-8"),
        json.dumps({"users": [_user_payload(uid)]}).encode("utf-8"),
    ]

    class _StubResponse:
        status = 200
        headers = {"Content-Type": "application/json"}

        def __init__(self, payload: bytes) -> None:
            self._payload = payload

        def read(self, amt: int | None = None) -> bytes:
            read_args.append(amt)
            return self._payload[:amt] if amt is not None else self._payload

        def close(self) -> None:
            pass

    class _StubOpener:
        def open(self, _request: object, *, timeout: float) -> _StubResponse:
            return _StubResponse(responses.pop(0))

    monkeypatch.setattr(
        "app.integrations.supabase_auth_admin.build_opener",
        lambda *_handlers: _StubOpener(),
    )

    adapter = SupabaseAuthAdmin(
        supabase_url="https://example.supabase.co",
        secret_key=SecretStr(_SECRET),
        timeout=2.0,
    )
    assert adapter.get_user(uid).outcome == "verified"
    assert adapter.list_users(1, 10).outcome == "listed"
    assert read_args == [64 * 1024 + 1, 4 * 1024 * 1024 + 1]
