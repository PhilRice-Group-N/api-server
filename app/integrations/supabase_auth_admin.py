"""Read-only Supabase Auth Admin API adapter implementing AuthAdminPort."""

from __future__ import annotations

import inspect
import json
import logging
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, OpenerDirector, Request, build_opener
from uuid import UUID

from pydantic import SecretStr

from app.domain.identity_contract import (
    ProviderIdentity,
    ProviderIdentitySummary,
    ProviderLookup,
    ProviderUserPage,
)

if TYPE_CHECKING:
    from app.config import Settings

logger = logging.getLogger(__name__)

_GET_BODY_CAP = 64 * 1024
_LIST_BODY_CAP = 4 * 1024 * 1024

TransportFn = Callable[
    [str, str, Mapping[str, str], float, int], tuple[int, Mapping[str, str], bytes]
]
ClockFn = Callable[[], datetime]


class _RejectRedirects(HTTPRedirectHandler):
    """Reject every redirect so Auth Admin calls cannot change origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        raise HTTPError(req.full_url, code, "Auth Admin redirects are not permitted", headers, fp)


def _urllib_transport(
    method: str,
    url: str,
    headers: Mapping[str, str],
    timeout: float,
    max_bytes: int = _LIST_BODY_CAP,
) -> tuple[int, Mapping[str, str], bytes]:
    opener: OpenerDirector = build_opener(_RejectRedirects())
    request = Request(url, headers=dict(headers), method=method)
    try:
        response = opener.open(request, timeout=timeout)
    except HTTPError as exc:
        try:
            body = exc.read(max_bytes + 1)
            if len(body) > max_bytes:
                raise URLError("Auth Admin response exceeded max_bytes") from None
            return exc.code, dict(exc.headers.items()) if exc.headers else {}, body
        finally:
            try:
                exc.close()
            except Exception:
                pass
    try:
        body = response.read(max_bytes + 1)
        if len(body) > max_bytes:
            raise URLError("Auth Admin response exceeded max_bytes")
        return response.status, dict(response.headers.items()), body
    finally:
        try:
            response.close()
        except Exception:
            pass


def _parse_iso_utc(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(UTC)


def _header_get(headers: Mapping[str, str], name: str) -> str | None:
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target:
            return value
    return None


def _has_next_link(link_header: str | None) -> bool:
    if not link_header:
        return False
    for part in link_header.split(","):
        segments = [seg.strip() for seg in part.split(";")]
        if any(seg == 'rel="next"' or seg == "rel='next'" for seg in segments[1:]):
            return True
    return False


def _log_warning(event_code: str, *, status: int | None = None) -> None:
    extra: dict[str, object] = {"event_code": event_code}
    if status is not None:
        extra["status"] = status
    logger.warning(event_code, extra=extra)


class SupabaseAuthAdmin:
    """Read-only Supabase Auth Admin API client (022 §8.1, §11.10)."""

    def __init__(
        self,
        *,
        supabase_url: str,
        secret_key: SecretStr,
        timeout: float,
        transport: TransportFn | None = None,
        clock: ClockFn | None = None,
    ) -> None:
        self._base_url = supabase_url.rstrip("/")
        self._issuer = f"{self._base_url}/auth/v1"
        self._secret_key = secret_key
        self._timeout = timeout
        self._transport: TransportFn = transport or _urllib_transport
        self._clock: ClockFn = clock or (lambda: datetime.now(UTC))

    def __repr__(self) -> str:
        return f"SupabaseAuthAdmin(issuer={self._issuer!r})"

    @property
    def issuer(self) -> str:
        return self._issuer

    @classmethod
    def from_settings(cls, settings: Settings) -> SupabaseAuthAdmin:
        if settings.auth_admin_backend != "supabase":
            raise ValueError("auth_admin_backend must be 'supabase'")
        assert settings.supabase_url is not None
        assert settings.supabase_secret_key is not None
        return cls(
            supabase_url=settings.supabase_url,
            secret_key=settings.supabase_secret_key,
            timeout=settings.auth_admin_timeout_seconds,
        )

    def _headers(self) -> dict[str, str]:
        return {
            "apikey": self._secret_key.get_secret_value(),
            "Accept": "application/json",
        }

    def _request(self, url: str, *, max_bytes: int) -> tuple[int, Mapping[str, str], bytes] | None:
        try:
            params = inspect.signature(self._transport).parameters.values()
            accepts_max_bytes = len(params) >= 5 or any(
                p.kind == inspect.Parameter.VAR_POSITIONAL for p in params
            )
            if accepts_max_bytes:
                return self._transport("GET", url, self._headers(), self._timeout, max_bytes)
            return self._transport("GET", url, self._headers(), self._timeout)  # type: ignore[call-arg]
        except (TimeoutError, URLError, OSError):
            _log_warning("auth_admin.transport_failed")
            return None

    def _log_non_200(self, status: int) -> None:
        if status in (401, 403):
            _log_warning("auth_admin.credential_rejected", status=status)
        elif status == 429:
            _log_warning("auth_admin.rate_limited", status=status)
        else:
            _log_warning("auth_admin.unexpected_status", status=status)

    def _parse_common_flags(
        self, raw: Mapping[str, Any], now: datetime
    ) -> tuple[bool, bool, bool, bool] | None:
        email_confirmed_at = raw.get("email_confirmed_at")
        if email_confirmed_at is None:
            email_confirmed = False
        else:
            if _parse_iso_utc(email_confirmed_at) is None:
                return None
            email_confirmed = True

        banned_until_raw = raw.get("banned_until")
        if banned_until_raw is None:
            banned = False
        else:
            banned_until = _parse_iso_utc(banned_until_raw)
            if banned_until is None:
                return None
            banned = banned_until > now

        deleted_at = raw.get("deleted_at")
        if deleted_at is None:
            deleted = False
        else:
            if _parse_iso_utc(deleted_at) is None:
                return None
            deleted = True

        is_anonymous = raw.get("is_anonymous")
        if not isinstance(is_anonymous, bool):
            return None

        return email_confirmed, banned, deleted, is_anonymous

    def get_user(self, auth_user_id: UUID) -> ProviderLookup:
        url = f"{self._issuer}/admin/users/{auth_user_id}"
        response = self._request(url, max_bytes=_GET_BODY_CAP)
        if response is None:
            return ProviderLookup("unavailable", None)

        status, _, body = response
        if status == 404:
            return ProviderLookup("absent", None)
        if status != 200:
            self._log_non_200(status)
            return ProviderLookup("unavailable", None)

        if len(body) > _GET_BODY_CAP:
            _log_warning("auth_admin.malformed_response", status=status)
            return ProviderLookup("unavailable", None)

        try:
            payload = json.loads(body)
        except (UnicodeDecodeError, json.JSONDecodeError):
            _log_warning("auth_admin.malformed_response", status=status)
            return ProviderLookup("inconclusive", None)

        if not isinstance(payload, Mapping):
            _log_warning("auth_admin.malformed_response", status=status)
            return ProviderLookup("inconclusive", None)

        raw_id = payload.get("id")
        if not isinstance(raw_id, str):
            _log_warning("auth_admin.malformed_response", status=status)
            return ProviderLookup("inconclusive", None)
        try:
            parsed_id = UUID(raw_id)
        except ValueError:
            _log_warning("auth_admin.malformed_response", status=status)
            return ProviderLookup("inconclusive", None)
        if parsed_id != auth_user_id:
            _log_warning("auth_admin.malformed_response", status=status)
            return ProviderLookup("inconclusive", None)

        raw_email = payload.get("email")
        if not isinstance(raw_email, str) or not raw_email.strip():
            _log_warning("auth_admin.malformed_response", status=status)
            return ProviderLookup("inconclusive", None)

        flags = self._parse_common_flags(payload, self._clock())
        if flags is None:
            _log_warning("auth_admin.malformed_response", status=status)
            return ProviderLookup("inconclusive", None)

        email_confirmed, banned, deleted, anonymous = flags
        return ProviderLookup(
            "verified",
            ProviderIdentity(
                auth_user_id=parsed_id,
                email_normalized=raw_email.strip().lower(),
                email_confirmed=email_confirmed,
                banned=banned,
                anonymous=anonymous,
                deleted=deleted,
            ),
        )

    def list_users(self, page: int, per_page: int) -> ProviderUserPage:
        if (
            isinstance(page, bool)
            or isinstance(per_page, bool)
            or page < 1
            or not (1 <= per_page <= 1000)
        ):
            raise ValueError("page must be >= 1 and per_page must be between 1 and 1000")

        url = f"{self._issuer}/admin/users?page={page}&per_page={per_page}"
        response = self._request(url, max_bytes=_LIST_BODY_CAP)
        if response is None:
            return ProviderUserPage("unavailable")

        status, headers, body = response
        if status != 200:
            self._log_non_200(status)
            return ProviderUserPage("unavailable")

        if len(body) > _LIST_BODY_CAP:
            _log_warning("auth_admin.malformed_response", status=status)
            return ProviderUserPage("unavailable")

        try:
            payload = json.loads(body)
        except (UnicodeDecodeError, json.JSONDecodeError):
            _log_warning("auth_admin.malformed_response", status=status)
            return ProviderUserPage("unavailable")

        if not isinstance(payload, Mapping):
            _log_warning("auth_admin.malformed_response", status=status)
            return ProviderUserPage("unavailable")

        users = payload.get("users")
        if not isinstance(users, list) or len(users) > per_page:
            _log_warning("auth_admin.malformed_response", status=status)
            return ProviderUserPage("unavailable")

        now = self._clock()
        identities: list[ProviderIdentitySummary] = []
        for item in users:
            if not isinstance(item, Mapping):
                _log_warning("auth_admin.malformed_response", status=status)
                return ProviderUserPage("unavailable")

            raw_id = item.get("id")
            if not isinstance(raw_id, str):
                _log_warning("auth_admin.malformed_response", status=status)
                return ProviderUserPage("unavailable")
            try:
                parsed_id = UUID(raw_id)
            except ValueError:
                _log_warning("auth_admin.malformed_response", status=status)
                return ProviderUserPage("unavailable")

            raw_email = item.get("email")
            if raw_email is None or (isinstance(raw_email, str) and not raw_email.strip()):
                continue
            if not isinstance(raw_email, str):
                _log_warning("auth_admin.malformed_response", status=status)
                return ProviderUserPage("unavailable")

            app_metadata = item.get("app_metadata")
            provider = app_metadata.get("provider") if isinstance(app_metadata, Mapping) else None
            if not isinstance(provider, str) or not provider.strip():
                _log_warning("auth_admin.malformed_response", status=status)
                return ProviderUserPage("unavailable")

            created_at = _parse_iso_utc(item.get("created_at"))
            if created_at is None:
                _log_warning("auth_admin.malformed_response", status=status)
                return ProviderUserPage("unavailable")

            flags = self._parse_common_flags(item, now)
            if flags is None:
                _log_warning("auth_admin.malformed_response", status=status)
                return ProviderUserPage("unavailable")

            email_confirmed, banned, deleted, anonymous = flags
            identities.append(
                ProviderIdentitySummary(
                    auth_user_id=parsed_id,
                    email=raw_email.strip(),
                    provider=provider.strip(),
                    created_at=created_at,
                    email_confirmed=email_confirmed,
                    banned=banned,
                    anonymous=anonymous,
                    deleted=deleted,
                )
            )

        has_more = self._compute_has_more(
            headers, page=page, per_page=per_page, raw_count=len(users)
        )
        return ProviderUserPage("listed", tuple(identities), has_more=has_more)

    @staticmethod
    def _compute_has_more(
        headers: Mapping[str, str],
        *,
        page: int,
        per_page: int,
        raw_count: int,
    ) -> bool:
        total_header = _header_get(headers, "X-Total-Count")
        if total_header is not None:
            try:
                total = int(total_header.strip())
            except ValueError:
                total = -1
            if total >= 0:
                return page * per_page < total

        if _has_next_link(_header_get(headers, "Link")):
            return True

        return raw_count == per_page


def from_settings(settings: Settings | None = None) -> SupabaseAuthAdmin:
    """Build SupabaseAuthAdmin from application Settings (CLI --provider-factory target)."""
    if settings is None:
        from app.config import Settings as AppSettings

        settings = AppSettings()
    return SupabaseAuthAdmin.from_settings(settings)
