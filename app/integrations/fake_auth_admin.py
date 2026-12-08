"""Deterministic Package L provider fake with explicit fault injection."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from threading import Lock
from uuid import UUID

from app.domain.identity_contract import (
    ProviderIdentity,
    ProviderIdentitySummary,
    ProviderLookup,
    ProviderUserPage,
)


class ProviderTimeout(TimeoutError):
    """A provider lookup timed out without exposing provider diagnostics."""


@dataclass(frozen=True, slots=True)
class ProviderFault:
    """A single deterministic failure returned by the next provider lookup."""

    outcome: str = "unavailable"


class FakeAuthAdmin:
    """Thread-safe fake provider. Package L only performs read-only lookups."""

    def __init__(
        self,
        identities: tuple[ProviderIdentity, ...] = (),
        *,
        issuer: str | None = None,
    ) -> None:
        self.issuer = issuer
        self._identities = {identity.auth_user_id: identity for identity in identities}
        self._faults: deque[ProviderFault] = deque()
        self._lock = Lock()
        self.calls: list[UUID] = []
        self._listing: list[ProviderIdentitySummary] = []
        self._list_faults: deque[str] = deque()
        self.list_calls: list[tuple[int, int]] = []

    def add(self, identity: ProviderIdentity) -> None:
        with self._lock:
            self._identities[identity.auth_user_id] = identity

    def inject(self, *faults: ProviderFault) -> None:
        with self._lock:
            self._faults.extend(faults)

    def get_user(self, auth_user_id: UUID) -> ProviderLookup:
        with self._lock:
            self.calls.append(auth_user_id)
            if self._faults:
                fault = self._faults.popleft()
                if fault.outcome == "timeout":
                    raise ProviderTimeout from None
                return ProviderLookup(outcome=fault.outcome, identity=None)  # type: ignore[arg-type]
            identity = self._identities.get(auth_user_id)
        if identity is None:
            return ProviderLookup(outcome="absent", identity=None)
        return ProviderLookup(outcome="verified", identity=identity)

    def set_listing(self, identities: tuple[ProviderIdentitySummary, ...]) -> None:
        """Replace the listing served by list_users and make each identity linkable."""
        with self._lock:
            self._listing = list(identities)
            for item in identities:
                self._identities[item.auth_user_id] = ProviderIdentity(
                    item.auth_user_id,
                    item.email,
                    item.email_confirmed,
                    item.banned,
                    item.anonymous,
                    item.deleted,
                )

    def inject_list_faults(self, *faults: str) -> None:
        """Queue "ok" (pass through), "timeout" or "unavailable" for upcoming list_users calls."""
        with self._lock:
            self._list_faults.extend(faults)

    def list_users(self, page: int, per_page: int) -> ProviderUserPage:
        with self._lock:
            self.list_calls.append((page, per_page))
            if self._list_faults:
                fault = self._list_faults.popleft()
                if fault == "timeout":
                    raise ProviderTimeout from None
                if fault != "ok":
                    return ProviderUserPage(outcome="unavailable")
            start = (page - 1) * per_page
            window = tuple(self._listing[start : start + per_page])
            return ProviderUserPage("listed", window, start + per_page < len(self._listing))
