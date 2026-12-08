"""Pending provider accounts per 022 §11.10 (proposed). Read-only; grants nothing."""

from __future__ import annotations

import base64
import binascii
import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TypeGuard
from uuid import UUID

from app.domain.identity_contract import (
    AuthAdminPort,
    ProviderIdentitySummary,
    ProviderUserPage,
    StorageUnavailable,
    UnitOfWorkFactory,
)
from app.services.account_lifecycle import LifecycleError

logger = logging.getLogger(__name__)

PROVIDER_PAGE_SIZE = 100
MAX_PROVIDER_PAGES = 10
MAX_PROVIDER_IDENTITIES = PROVIDER_PAGE_SIZE * MAX_PROVIDER_PAGES  # 1,000 (022 §11.10).
ELIGIBLE_PROVIDERS = frozenset({"email", "google"})


@dataclass(frozen=True, slots=True)
class PendingPage:
    items: tuple[ProviderIdentitySummary, ...]
    next_after: tuple[datetime, UUID] | None


def _provider_unavailable() -> LifecycleError:
    return LifecycleError(
        503,
        "auth_provider_unavailable",
        "Authentication provider is temporarily unavailable.",
        {},
    )


def encode_pending_cursor(created_at: datetime, auth_user_id: UUID) -> str:
    stamp = created_at.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
    raw = f"v1|{stamp}|{auth_user_id}".encode("ascii")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def decode_pending_cursor(cursor: str) -> tuple[datetime, UUID]:
    try:
        if not cursor or "=" in cursor or len(cursor) % 4 == 1:
            raise ValueError
        raw = base64.b64decode(cursor + "=" * (-len(cursor) % 4), altchars=b"-_", validate=True)
        version, stamp, uid = raw.decode("ascii").split("|")
        if version != "v1":
            raise ValueError
        created_at = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        offset = created_at.utcoffset()
        if offset is None or offset.total_seconds() != 0:
            raise ValueError
        parsed_uid = UUID(uid)
        if str(parsed_uid) != uid:
            raise ValueError
        return created_at.astimezone(UTC), parsed_uid
    except (ValueError, TypeError, binascii.Error, UnicodeDecodeError):
        raise ValueError("Invalid pagination cursor.") from None


def _valid_page_envelope(result: object) -> TypeGuard[ProviderUserPage]:
    try:
        return (
            isinstance(result, ProviderUserPage)
            and result.outcome == "listed"
            and isinstance(result.has_more, bool)
            and isinstance(result.identities, tuple)
        )
    except Exception:
        return False


def _valid_summary(identity: object) -> bool:
    try:
        return (
            isinstance(identity, ProviderIdentitySummary)
            and isinstance(identity.auth_user_id, UUID)
            and isinstance(identity.email, str)
            and bool(identity.email.strip())
            and len(identity.email) <= 254
            and isinstance(identity.provider, str)
            and bool(identity.provider.strip())
            and isinstance(identity.created_at, datetime)
            and identity.created_at.utcoffset() == timedelta(0)
            and isinstance(identity.email_confirmed, bool)
            and isinstance(identity.banned, bool)
            and isinstance(identity.anonymous, bool)
            and isinstance(identity.deleted, bool)
        )
    except Exception:
        return False


def _eligible(identity: ProviderIdentitySummary) -> bool:
    return (
        identity.email_confirmed
        and not identity.anonymous
        and not identity.banned
        and not identity.deleted
        and identity.provider in ELIGIBLE_PROVIDERS
    )


class PendingAccountsService:
    def __init__(self, factory: UnitOfWorkFactory, provider: AuthAdminPort) -> None:
        self.factory = factory
        self.provider = provider

    def list_pending(self, *, limit: int, after: str | None) -> PendingPage:
        try:
            cursor = decode_pending_cursor(after) if after is not None else None
        except ValueError:
            raise LifecycleError(
                422,
                "validation_error",
                "Request validation failed.",
                {
                    "errors": [
                        {
                            "type": "value_error",
                            "loc": ["query", "after"],
                            "msg": "Invalid pagination cursor.",
                        }
                    ]
                },
            ) from None

        identities, read_count = self._read_provider()
        candidates = [item for item in identities if _eligible(item)]
        try:
            with self.factory.read() as scope:
                linked = scope.users.linked_auth_uids([item.auth_user_id for item in candidates])
        except StorageUnavailable:
            raise LifecycleError(
                503, "database_unavailable", "Database is unavailable.", {}
            ) from None

        pending = sorted(
            (item for item in candidates if item.auth_user_id not in linked),
            key=lambda item: (item.created_at, item.auth_user_id),
        )
        if cursor is not None:
            pending = [item for item in pending if (item.created_at, item.auth_user_id) > cursor]
        items = tuple(pending[:limit])
        next_after = None
        if len(pending) > limit and items:
            next_after = items[-1].created_at, items[-1].auth_user_id
        logger.info(
            "Pending accounts listed",
            extra={
                "event_code": "pending_accounts.listed",
                "read_count": read_count,
                "listed_count": len(items),
            },
        )
        return PendingPage(items, next_after)

    def _read_provider(self) -> tuple[list[ProviderIdentitySummary], int]:
        seen: dict[UUID, ProviderIdentitySummary] = {}
        read_count = 0
        has_more = True
        for page in range(1, MAX_PROVIDER_PAGES + 1):
            try:
                result = self.provider.list_users(page, PROVIDER_PAGE_SIZE)
                if not _valid_page_envelope(result):
                    self._log_unavailable("pending_accounts.provider_failed", read_count)
                    raise _provider_unavailable()
                page_items = tuple(result.identities)
                has_more = result.has_more
            except LifecycleError:
                raise
            except Exception:
                self._log_unavailable("pending_accounts.provider_failed", read_count)
                raise _provider_unavailable() from None

            for identity in page_items[:PROVIDER_PAGE_SIZE]:
                if not _valid_summary(identity):
                    self._log_unavailable("pending_accounts.provider_failed", read_count)
                    raise _provider_unavailable()

            if (
                len(page_items) > PROVIDER_PAGE_SIZE
                or read_count + len(page_items) > MAX_PROVIDER_IDENTITIES
            ):
                read_count += len(page_items)
                self._log_unavailable("pending_scan_bound_exceeded", read_count)
                raise _provider_unavailable()

            for identity in page_items:
                read_count += 1
                seen.setdefault(identity.auth_user_id, identity)
            if not has_more:
                break
        if has_more:
            self._log_unavailable("pending_scan_bound_exceeded", read_count)
            raise _provider_unavailable()
        return list(seen.values()), read_count

    @staticmethod
    def _log_unavailable(event_code: str, read_count: int) -> None:
        logger.warning(
            "Pending accounts provider listing unavailable",
            extra={"event_code": event_code, "read_count": read_count},
        )
