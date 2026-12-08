"""Contract conformance replay against vendored m1-identity/0.3.0-proposed fixtures (#7).

Normative source: Plan 022 (§7.2, §10, §11). Comparison rules and explicit Package P
exclusions are documented in ``tests/contracts/m1-identity/CONFORMANCE.md``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.config import Settings
from app.domain.identity_contract import (
    ProviderIdentity,
    ProviderIdentitySummary,
    Role,
    StorageUnavailable,
    TokenFailure,
    UserRecord,
)
from app.integrations.fake_auth_admin import ProviderFault
from app.main import create_app
from app.models.identity import AuditEvent
from app.security.auth import HumanTokenVerifier
from app.services.account_lifecycle import decode_cursor
from app.services.pending_accounts import decode_pending_cursor
from tests.test_auth_verifier import mint, rsa_jwk
from tests.test_m1_integration import ISSUER, _runtime_db_url

CONTRACT_DIR = Path(__file__).resolve().parent / "contracts" / "m1-identity"
FIXTURES_DIR = CONTRACT_DIR / "fixtures"
EXPECTED_SOURCE_COMMIT = "7b428af490c287fd38f2d9f22d0a2a5c6281bf8d"
EXPECTED_CONTRACT_VERSION = "m1-identity/0.3.0-proposed"

_REQ_ID_RE = re.compile(r"^req_[0-9a-f]{32}$")
_BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_RFC3339_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$")
_CORS_SAFELISTED_HEADERS = frozenset({"accept", "accept-language", "content-language"})
SPECIFIED_VALIDATION_MESSAGES: dict[str, str] = {
    "json_invalid": "Malformed JSON.",
}

PACKAGE_P_REASON = (
    "Package P server-side provisioning deferred per Proposal 026 "
    "(Package L link-only implemented)."
)

EXCLUDED_FIXTURES: dict[str, str] = {
    "users-create-P-200-replay-completed": PACKAGE_P_REASON,
    "users-create-P-200-replay-completed-edited": PACKAGE_P_REASON,
    "users-create-P-201": PACKAGE_P_REASON,
    "users-create-P-202-pending": PACKAGE_P_REASON,
    "users-create-P-202-replay-pending": PACKAGE_P_REASON,
    "users-create-P-409-identity-unlinked": PACKAGE_P_REASON,
    "users-create-P-409-in-progress": PACKAGE_P_REASON,
    "users-create-P-409-key-reuse": PACKAGE_P_REASON,
    "users-create-P-409-replay-abandoned": PACKAGE_P_REASON,
    "users-create-P-409-replay-already-linked": PACKAGE_P_REASON,
    "users-create-P-409-replay-needs-attention": PACKAGE_P_REASON,
    "users-create-P-422-provisioning-rejected": PACKAGE_P_REASON,
    "users-create-P-422-replay-failed": PACKAGE_P_REASON,
}

# Pure middleware / token / JWKS / syntactic-JSON / simulated-DB-outage fixtures that do not
# execute live SQL queries (replayed against the real FastAPI app on SQLite).
REPLAYED_NON_DB_FIXTURE_IDS: frozenset[str] = frozenset(
    {
        "auth-me-401-expired",
        "auth-me-401-invalid",
        "auth-me-401-malformed",
        "auth-me-401-missing",
        "auth-me-401-unknown-kid-success-cooldown",
        "auth-me-503-database-unavailable",
        "auth-me-503-keys-unavailable",
        "auth-me-503-stale-grace-expired",
        "auth-me-503-unknown-kid-failed-cooldown",
        "auth-me-503-unknown-kid-outage",
        "cors-preflight-allowed",
        "cors-preflight-disallowed",
        "users-patch-422-malformed-json",
        "users-post-422-malformed-json",
    }
)

# Database-backed fixtures replayed on BOTH SQLite WAL and PostgreSQL 17 (gv_api_test_* login).
REPLAYED_DB_FIXTURE_IDS: frozenset[str] = frozenset(
    {
        "audit-correlation",
        "auth-me-200-active",
        "auth-me-200-evaluator",
        "auth-me-200-stale-known-key",
        "auth-me-403-inactive",
        "auth-me-403-not-provisioned",
        "cors-actual-response-headers",
        "pending-accounts-200-admin",
        "pending-accounts-403-operator",
        "pending-accounts-503-provider-unavailable",
        "users-create-422-validation-safe",
        "users-create-L-200-replay",
        "users-create-L-201",
        "users-create-L-409-already-exists",
        "users-create-L-409-repeat-inactive",
        "users-create-L-409-repeat-name-changed",
        "users-create-L-409-repeat-role-changed",
        "users-create-L-422-verification-failed",
        "users-create-L-503-provider-unavailable",
        "users-create-L-503-repeat-outage",
        "users-get-200-admin",
        "users-get-403-evaluator-existing",
        "users-get-403-evaluator-nonexistent",
        "users-get-403-invalid-query",
        "users-get-403-invalid-uuid",
        "users-get-404-admin",
        "users-get-422-invalid-query",
        "users-get-422-invalid-uuid",
        "users-list-200-admin",
        "users-list-200-last-page",
        "users-list-403-operator",
        "users-patch-200-deactivate",
        "users-patch-409-last-admin",
        "users-patch-409-version-conflict",
    }
)


@pytest.fixture(autouse=True)
def _require_explicit_postgres(request: pytest.FixtureRequest) -> None:
    if (
        request.node.get_closest_marker("postgres")
        and "GV_TEST_POSTGRES_ADMIN_URL" not in os.environ
    ):
        pytest.skip("Set GV_TEST_POSTGRES_ADMIN_URL to run M1 PostgreSQL acceptance tests.")


def _utc(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    assert parsed.utcoffset() == timedelta(0)
    return parsed.astimezone(UTC)


@dataclass(frozen=True, slots=True)
class _DirectoryUser:
    label: str
    user_id: UUID
    auth_user_id: UUID
    email: str
    display_name: str
    role: Role
    is_active: bool
    version: int
    created_at: datetime
    updated_at: datetime
    created_by: UUID | None
    deactivated_at: datetime | None = None


ADMIN_A_ID = UUID("3f6c1a2e-8b4d-4c1e-9a7f-2d5e6b7c8a90")
UNPROVISIONED_SUB = UUID("c3d4e5f6-a7b8-4c9d-8e0f-2a3b4c5d6e7f")
PENDING_TWO_SUB = UUID("f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b")
PENDING_THREE_SUB = UUID("a9b8c7d6-e5f4-4321-8765-1a2b3c4d5e6f")
MISMATCH_CANDIDATE_SUB = UUID("8c9d0e1f-2a3b-4c4d-9e5f-6a7b8c9d0e1f")

DIRECTORY: dict[str, _DirectoryUser] = {
    "admin-a": _DirectoryUser(
        label="admin-a",
        user_id=ADMIN_A_ID,
        auth_user_id=UUID("a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"),
        email="admin.a@example.invalid",
        display_name="Admin A",
        role="admin",
        is_active=True,
        version=1,
        created_at=_utc("2026-12-01T09:00:00.000000Z"),
        updated_at=_utc("2026-12-01T09:00:00.000000Z"),
        created_by=None,
    ),
    "admin-b": _DirectoryUser(
        label="admin-b",
        user_id=UUID("1b3d5f7a-9c2e-4d6f-8a1b-3c5e7f9a2b4d"),
        auth_user_id=UUID("e5f6a7b8-c9d0-4e1f-8a2b-4c5d6e7f8091"),
        email="admin.b@example.invalid",
        display_name="Admin B",
        role="admin",
        is_active=True,
        version=1,
        created_at=_utc("2026-12-01T09:30:00.000000Z"),
        updated_at=_utc("2026-12-01T09:30:00.000000Z"),
        created_by=ADMIN_A_ID,
    ),
    "researcher-r": _DirectoryUser(
        label="researcher-r",
        user_id=UUID("5b7e9d1f-2a4c-4e6b-8d0f-1a3c5e7b9d2f"),
        auth_user_id=UUID("b2c3d4e5-f6a7-4b8c-9d0e-1f2a3b4c5d6e"),
        email="researcher.r@example.invalid",
        display_name="Researcher R",
        role="researcher",
        is_active=True,
        version=3,
        created_at=_utc("2026-12-01T10:00:00.000000Z"),
        updated_at=_utc("2026-12-02T14:20:00.000000Z"),
        created_by=ADMIN_A_ID,
    ),
    "operator-o": _DirectoryUser(
        label="operator-o",
        user_id=UUID("7d9f1b3e-4c6a-4e8b-a0c2-3e5a7c9e1b4d"),
        auth_user_id=UUID("11111111-1111-4111-8111-111111111111"),
        email="operator.o@example.invalid",
        display_name="Operator O",
        role="operator",
        is_active=True,
        version=1,
        created_at=_utc("2026-12-01T10:05:00.000000Z"),
        updated_at=_utc("2026-12-01T10:05:00.000000Z"),
        created_by=ADMIN_A_ID,
    ),
    "evaluator-e": _DirectoryUser(
        label="evaluator-e",
        user_id=UUID("9e1a3c5b-6d8f-4a0c-b2e4-5f7a9c1e3b6d"),
        auth_user_id=UUID("22222222-2222-4222-8222-222222222222"),
        email="evaluator.e@example.invalid",
        display_name="Evaluator E",
        role="evaluator",
        is_active=True,
        version=1,
        created_at=_utc("2026-12-01T10:10:00.000000Z"),
        updated_at=_utc("2026-12-01T10:10:00.000000Z"),
        created_by=ADMIN_A_ID,
    ),
    "inactive-i": _DirectoryUser(
        label="inactive-i",
        user_id=UUID("2c4e6a8b-0d2f-4b4d-86f8-7a9c1e3f5b8d"),
        auth_user_id=UUID("33333333-3333-4333-8333-333333333333"),
        email="inactive.i@example.invalid",
        display_name="Inactive I",
        role="researcher",
        is_active=False,
        version=2,
        created_at=_utc("2026-12-01T10:15:00.000000Z"),
        updated_at=_utc("2026-12-02T08:00:00.000000Z"),
        created_by=ADMIN_A_ID,
        deactivated_at=_utc("2026-12-02T08:00:00.000000Z"),
    ),
    "new-n": _DirectoryUser(
        label="new-n",
        user_id=UUID("4a6c8e0f-2b4d-4f6a-88c0-9e1b3d5f7a2c"),
        auth_user_id=UUID("d4e5f6a7-b8c9-4d0e-9f1a-3b4c5d6e7f80"),
        email="new.operator@example.invalid",
        display_name="New Operator N",
        role="operator",
        is_active=True,
        version=1,
        created_at=_utc("2026-12-03T08:15:30.123456Z"),
        updated_at=_utc("2026-12-03T08:15:30.123456Z"),
        created_by=ADMIN_A_ID,
    ),
}

_SIGNING_KEY = ec.generate_private_key(ec.SECP256R1())
_SIGNING_PUB_PEM = (
    _SIGNING_KEY.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
)
_OTHER_KEY = ec.generate_private_key(ec.SECP256R1())
_RSA_KNOWN_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_RSA_UNKNOWN_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)

FORBIDDEN_LEAK_SUBSTRINGS: tuple[str, ...] = (
    "@example.invalid",
    "SYNTHETIC-SENSITIVE-VALUE",
    "synthetic-invalid-limit",
    "synthetic-invalid-id",
    "synthetic-malformed-property",
    "is_admin",
    "superuser",
    *(str(item.auth_user_id) for item in DIRECTORY.values()),
    str(UNPROVISIONED_SUB),
    str(PENDING_TWO_SUB),
    str(MISMATCH_CANDIDATE_SUB),
)


def _load_fixture(fixture_id: str) -> dict[str, Any]:
    return json.loads((FIXTURES_DIR / f"{fixture_id}.json").read_text(encoding="utf-8"))


def _subject_for_label(label: str) -> UUID:
    if label == "unprovisioned":
        return UNPROVISIONED_SUB
    return DIRECTORY[label].auth_user_id


def _mint_for_placeholder(placeholder: str) -> str:
    if placeholder == "expired":
        exp = (datetime.now(UTC) - timedelta(minutes=5)).timestamp()
        return mint(
            _SIGNING_KEY,
            alg="ES256",
            claims={"sub": str(DIRECTORY["researcher-r"].auth_user_id), "exp": exp},
        )
    if placeholder == "malformed":
        return "not-a-valid-jwt"
    if placeholder == "invalid-signature":
        return mint(
            _OTHER_KEY,
            alg="ES256",
            claims={"sub": str(DIRECTORY["researcher-r"].auth_user_id)},
        )
    return mint(_SIGNING_KEY, alg="ES256", claims={"sub": str(_subject_for_label(placeholder))})


def _configure_jwks_scenario(app: FastAPI, fixture_id: str) -> tuple[str | None, Any]:
    """Attach a controlled-clock JWKS verifier for the 6 JWKS cache/grace/cooldown fixtures."""
    researcher_sub = str(DIRECTORY["researcher-r"].auth_user_id)
    clock = [0.0]
    online = [True]
    fetches = [0]

    def fetch_jwks() -> dict[str, object]:
        fetches[0] += 1
        if not online[0]:
            raise OSError("Simulated JWKS outage")
        return {"keys": [rsa_jwk(_RSA_KNOWN_KEY, "known-kid")]}

    verifier = HumanTokenVerifier(
        issuer=ISSUER,
        audience="authenticated",
        fetch_jwks=fetch_jwks,
        clock=lambda: clock[0],
        cache_ttl=600,
        stale_grace=1800,
        refresh_interval=60,
    )
    known_token = mint(_RSA_KNOWN_KEY, kid="known-kid", claims={"sub": researcher_sub})
    unknown_token = mint(_RSA_UNKNOWN_KEY, kid="unknown-kid", claims={"sub": researcher_sub})

    if fixture_id == "auth-me-503-keys-unavailable":
        online[0] = False
        app.state.token_verifier = verifier
        return known_token, lambda: fetches[0] == 1

    # Remaining JWKS scenarios start with a warm cache at t=0.
    verifier.verify(f"Bearer {known_token}")
    assert fetches[0] == 1

    if fixture_id == "auth-me-200-stale-known-key":
        clock[0], online[0] = 601.0, False
        app.state.token_verifier = verifier
        return known_token, lambda: fetches[0] == 2

    if fixture_id == "auth-me-401-unknown-kid-success-cooldown":
        clock[0] = 10.0  # Within 60s refresh_interval after t=0 success; refresh is throttled.
        app.state.token_verifier = verifier
        return unknown_token, lambda: fetches[0] == 1

    if fixture_id == "auth-me-503-stale-grace-expired":
        clock[0], online[0] = 2400.0, False  # At ttl(600) + grace(1800) boundary.
        app.state.token_verifier = verifier
        return known_token, lambda: fetches[0] == 2

    if fixture_id == "auth-me-503-unknown-kid-outage":
        clock[0], online[0] = 61.0, False  # Known key still fresh, but unknown kid refresh fails.
        app.state.token_verifier = verifier
        return unknown_token, lambda: fetches[0] == 2

    if fixture_id == "auth-me-503-unknown-kid-failed-cooldown":
        clock[0], online[0] = 61.0, False
        with pytest.raises(TokenFailure):
            verifier.verify(f"Bearer {unknown_token}")
        assert fetches[0] == 2
        clock[0] = 70.0  # Cooldown following failed refresh at t=61; no third fetch.
        app.state.token_verifier = verifier
        return unknown_token, lambda: fetches[0] == 2

    return None, None


def _seed_directory(app: FastAPI, fixture_id: str) -> None:
    labels = ["admin-a", "admin-b", "researcher-r", "operator-o", "evaluator-e", "inactive-i"]
    if fixture_id == "users-patch-409-last-admin":
        labels.remove("admin-b")
    existing_new_n_fixtures = {
        "users-create-L-200-replay",
        "users-create-L-409-already-exists",
        "users-create-L-409-repeat-inactive",
        "users-create-L-409-repeat-name-changed",
        "users-create-L-409-repeat-role-changed",
        "users-create-L-503-repeat-outage",
    }
    if fixture_id in existing_new_n_fixtures:
        labels.append("new-n")

    with app.state.identity_uow_factory.write() as scope:
        scope.acquire_admin_guard()
        for label in labels:
            entry = DIRECTORY[label]
            display_name = entry.display_name
            role: Role = entry.role
            is_active = entry.is_active
            updated_at = entry.updated_at
            deactivated_at = entry.deactivated_at
            version = entry.version

            if label == "new-n":
                if fixture_id == "users-create-L-409-repeat-name-changed":
                    display_name = "Renamed Operator N"
                    version = 2
                elif fixture_id == "users-create-L-409-repeat-role-changed":
                    role = "researcher"
                    version = 2
                elif fixture_id == "users-create-L-409-repeat-inactive":
                    is_active = False
                    deactivated_at = _utc("2026-12-03T12:00:00.000000Z")
                    updated_at = deactivated_at
                    version = 2

            scope.users.insert(
                UserRecord(
                    id=entry.user_id,
                    auth_user_id=entry.auth_user_id,
                    display_name=display_name,
                    role=role,
                    is_active=is_active,
                    creation_source="bootstrap" if label == "admin-a" else "admin",
                    bootstrap_slot=1 if label == "admin-a" else None,
                    created_by_user_id=entry.created_by,
                    created_at=entry.created_at,
                    updated_at=updated_at,
                    deactivated_at=deactivated_at,
                    deactivated_by_user_id=ADMIN_A_ID if not is_active else None,
                    version=version,
                )
            )
        scope.commit()

    provider = app.state.auth_admin
    for entry in DIRECTORY.values():
        provider.add(ProviderIdentity(entry.auth_user_id, entry.email, True, False, False))
    provider.add(
        ProviderIdentity(MISMATCH_CANDIDATE_SUB, "actual.owner@example.invalid", True, False, False)
    )
    # Seed linked identities plus three eligible pending identities so limit=2 yields next_after.
    provider.set_listing(
        (
            *(
                ProviderIdentitySummary(
                    auth_user_id=entry.auth_user_id,
                    email=entry.email,
                    provider="email",
                    created_at=entry.created_at,
                    email_confirmed=True,
                    banned=False,
                    anonymous=False,
                    deleted=False,
                )
                for entry in DIRECTORY.values()
                if entry.label != "new-n"
            ),
            ProviderIdentitySummary(
                auth_user_id=UNPROVISIONED_SUB,
                email="pending.one@example.invalid",
                provider="email",
                created_at=_utc("2026-12-04T08:00:00.000000Z"),
                email_confirmed=True,
                banned=False,
                anonymous=False,
                deleted=False,
            ),
            ProviderIdentitySummary(
                auth_user_id=PENDING_TWO_SUB,
                email="pending.two@example.invalid",
                provider="google",
                created_at=_utc("2026-12-04T09:00:00.000000Z"),
                email_confirmed=True,
                banned=False,
                anonymous=False,
                deleted=False,
            ),
            ProviderIdentitySummary(
                auth_user_id=PENDING_THREE_SUB,
                email="pending.three@example.invalid",
                provider="email",
                created_at=_utc("2026-12-04T10:00:00.000000Z"),
                email_confirmed=True,
                banned=False,
                anonymous=False,
                deleted=False,
            ),
        )
    )
    provider.list_calls.clear()

    if fixture_id == "users-create-L-503-provider-unavailable":
        provider.inject(ProviderFault("timeout"))
    elif fixture_id == "users-create-L-503-repeat-outage":
        provider.inject(ProviderFault("unavailable"))
    elif fixture_id == "pending-accounts-503-provider-unavailable":
        provider.inject_list_faults("timeout")


def _assert_safe_text(text: str, *, allow_emails: bool = False) -> None:
    assert isinstance(text, str) and text.strip()
    for marker in FORBIDDEN_LEAK_SUBSTRINGS:
        if allow_emails and marker == "@example.invalid":
            continue
        assert marker not in text


def _assert_headers_conform(fixture_id: str, expected_headers: dict[str, str], actual) -> None:
    req_id = actual.headers.get("X-Request-ID", "")
    assert _REQ_ID_RE.fullmatch(req_id), f"{fixture_id}: invalid X-Request-ID {req_id!r}"
    assert "access-control-allow-credentials" not in {k.lower() for k in actual.headers}
    if fixture_id == "cors-preflight-disallowed":
        assert "access-control-allow-origin" not in {k.lower() for k in actual.headers}

    for name, expected_value in expected_headers.items():
        if name == "X-Request-ID":
            continue
        if name == "Location":
            created_id = actual.json()["user"]["id"]
            assert actual.headers.get("Location") == f"/v1/users/{created_id}"
            continue
        if name == "Access-Control-Allow-Methods":
            actual_methods = {
                m.strip() for m in actual.headers.get(name, "").split(",") if m.strip()
            }
            expected_methods = {m.strip() for m in expected_value.split(",") if m.strip()}
            assert actual_methods == expected_methods
            continue
        if name == "Access-Control-Allow-Headers":
            actual_hdrs = {
                h.strip().lower() for h in actual.headers.get(name, "").split(",") if h.strip()
            }
            expected_hdrs = {h.strip().lower() for h in expected_value.split(",") if h.strip()}
            assert expected_hdrs <= actual_hdrs
            assert actual_hdrs - expected_hdrs <= _CORS_SAFELISTED_HEADERS
            continue
        if name == "Vary":
            vary_tokens = {
                t.strip().lower() for t in actual.headers.get("Vary", "").split(",") if t.strip()
            }
            assert "origin" in vary_tokens
            continue
        assert actual.headers.get(name) == expected_value, (
            f"{fixture_id}: header {name!r} expected {expected_value!r}, "
            f"got {actual.headers.get(name)!r}"
        )


def _assert_timestamp_str(raw: object) -> datetime:
    assert isinstance(raw, str) and _RFC3339_UTC_RE.fullmatch(raw), f"Bad RFC3339 timestamp {raw!r}"
    return _utc(raw)


def _assert_user_dto_matches(
    fixture_id: str,
    expected_user: dict[str, Any],
    actual_user: dict[str, Any],
    *,
    dynamic_id: bool = False,
    dynamic_created: bool = False,
    dynamic_updated: bool = False,
    dynamic_deactivated: bool = False,
) -> None:
    assert set(actual_user) == set(expected_user)
    if dynamic_id:
        parsed_id = UUID(actual_user["id"])
        assert str(parsed_id) == actual_user["id"] and parsed_id.version == 4
    else:
        assert actual_user["id"] == expected_user["id"]

    assert actual_user["display_name"] == expected_user["display_name"]
    assert actual_user["role"] == expected_user["role"]
    assert actual_user["is_active"] == expected_user["is_active"]
    assert actual_user["created_by_user_id"] == expected_user["created_by_user_id"]
    assert actual_user["version"] == expected_user["version"]

    created_dt = _assert_timestamp_str(actual_user["created_at"])
    updated_dt = _assert_timestamp_str(actual_user["updated_at"])
    if not dynamic_created:
        assert created_dt == _utc(expected_user["created_at"]), fixture_id
    if not dynamic_updated:
        assert updated_dt == _utc(expected_user["updated_at"]), fixture_id
    if dynamic_created and dynamic_updated:
        assert created_dt == updated_dt

    if expected_user["deactivated_at"] is None:
        assert actual_user["deactivated_at"] is None
    else:
        deact_dt = _assert_timestamp_str(actual_user["deactivated_at"])
        if dynamic_deactivated:
            assert deact_dt == updated_dt
        else:
            assert deact_dt == _utc(expected_user["deactivated_at"]), fixture_id


def _assert_error_envelope(
    fixture_id: str,
    expected_body: dict[str, Any],
    actual_body: dict[str, Any],
    req_id: str,
    sent_bearer: str | None,
) -> None:
    assert set(actual_body) == {"error", "message", "request_id", "details"}
    assert actual_body["error"] == expected_body["error"]
    assert actual_body["request_id"] == req_id
    _assert_safe_text(actual_body["message"])
    if sent_bearer:
        assert sent_bearer not in actual_body["message"]

    if expected_body["error"] == "validation_error":
        assert set(actual_body["details"]) == {"errors"}
        actual_errors = actual_body["details"]["errors"]
        expected_errors = expected_body["details"]["errors"]
        assert len(actual_errors) == len(expected_errors)
        for exp_item, act_item in zip(expected_errors, actual_errors, strict=True):
            assert set(act_item) == {"type", "loc", "msg"}
            assert act_item["type"] == exp_item["type"]
            assert act_item["loc"] == exp_item["loc"]
            if exp_item["type"] in SPECIFIED_VALIDATION_MESSAGES:
                assert exp_item["msg"] == SPECIFIED_VALIDATION_MESSAGES[exp_item["type"]]
                assert act_item["msg"] == exp_item["msg"]
            _assert_safe_text(act_item["msg"])
    else:
        assert actual_body["details"] == expected_body["details"], fixture_id


def _replay_fixture(app: FastAPI, fixture: dict[str, Any], *, seed_db: bool) -> None:
    fixture_id = fixture["fixture_id"]
    if seed_db:
        _seed_directory(app, fixture_id)

    jwks_token, post_jwks_assertion = _configure_jwks_scenario(app, fixture_id)

    if fixture_id == "auth-me-503-database-unavailable":

        def _unavailable_read():
            raise StorageUnavailable

        app.state.identity_uow_factory.read = _unavailable_read  # type: ignore[method-assign]

    req = fixture["request"]
    headers = {k: v for k, v in req["headers"].items() if k != "Authorization"}
    sent_bearer: str | None = None
    if "Authorization" in req["headers"]:
        raw_auth = req["headers"]["Authorization"]
        match = re.search(r"<synthetic-access-token:([^>]+)>", raw_auth)
        assert match is not None
        sent_bearer = (
            jwks_token if jwks_token is not None else _mint_for_placeholder(match.group(1))
        )
        headers["Authorization"] = f"Bearer {sent_bearer}"

    request_kwargs: dict[str, Any] = {}
    if req["body"] is not None:
        if isinstance(req["body"], str):
            request_kwargs["content"] = req["body"].encode("utf-8")
        else:
            request_kwargs["json"] = req["body"]

    with TestClient(app, raise_server_exceptions=False) as client:
        path = req["path"]
        if fixture_id == "users-list-200-last-page":
            # Cursors are opaque (022 §11.7); obtain the continuation cursor from prior pages.
            p1 = client.get("/v1/users?limit=2", headers=headers)
            assert p1.status_code == 200 and p1.json()["next_after"] is not None
            p2 = client.get(f"/v1/users?after={p1.json()['next_after']}&limit=2", headers=headers)
            assert p2.status_code == 200 and p2.json()["next_after"] is not None
            path = f"/v1/users?after={p2.json()['next_after']}&limit=2"

        actual = client.request(req["method"], path, headers=headers, **request_kwargs)

        if fixture_id in {"users-list-200-admin", "pending-accounts-200-admin"}:
            route_base = path.split("?", 1)[0]
            bad_cursor = client.get(f"{route_base}?after=malformed-cursor", headers=headers)
            assert bad_cursor.status_code == 422
            assert bad_cursor.json()["error"] == "validation_error"

    if post_jwks_assertion is not None:
        assert post_jwks_assertion(), f"{fixture_id}: unexpected JWKS fetch count"
    if fixture_id == "pending-accounts-403-operator":
        assert app.state.auth_admin.list_calls == []

    expected = fixture["response"]
    assert actual.status_code == expected["status"], (
        f"{fixture_id}: expected status {expected['status']}, got {actual.status_code} "
        f"({actual.text})"
    )
    _assert_headers_conform(fixture_id, expected["headers"], actual)

    req_id = actual.headers["X-Request-ID"]
    if fixture_id == "audit-correlation":
        assert req_id != "client-supplied-123"

    expected_body = expected["body"]
    if isinstance(expected_body, str):
        assert actual.text == expected_body
        return

    actual_body = actual.json()
    if expected["status"] >= 400:
        _assert_error_envelope(fixture_id, expected_body, actual_body, req_id, sent_bearer)
        return

    assert set(actual_body) == set(expected_body)

    # 200 /v1/auth/me
    if req["path"] == "/v1/auth/me":
        assert actual_body == expected_body
        return

    # 200 /v1/pending-accounts
    if req["path"].startswith("/v1/pending-accounts"):
        assert len(actual_body["items"]) == len(expected_body["items"])
        for exp_item, act_item in zip(expected_body["items"], actual_body["items"], strict=True):
            assert set(act_item) == {"auth_user_id", "email", "provider", "created_at"}
            assert act_item["auth_user_id"] == exp_item["auth_user_id"]
            assert act_item["email"] == exp_item["email"]
            assert act_item["provider"] == exp_item["provider"]
            assert _assert_timestamp_str(act_item["created_at"]) == _utc(exp_item["created_at"])
        cursor = actual_body["next_after"]
        assert isinstance(cursor, str) and _BASE64URL_RE.fullmatch(cursor)
        assert cursor == expected_body["next_after"]
        decoded_ts, decoded_uid = decode_pending_cursor(cursor)
        assert (decoded_ts, str(decoded_uid)) == (
            _utc(expected_body["items"][-1]["created_at"]),
            expected_body["items"][-1]["auth_user_id"],
        )
        return

    # 200/201 POST /v1/users
    if req["method"] == "POST" and req["path"] == "/v1/users":
        is_created = expected["status"] == 201
        assert actual_body["operation_id"] is None
        _assert_user_dto_matches(
            fixture_id,
            expected_body["user"],
            actual_body["user"],
            dynamic_id=is_created,
            dynamic_created=is_created,
            dynamic_updated=is_created,
        )
        return

    # 200 GET /v1/users (paginated)
    if req["method"] == "GET" and req["path"].startswith("/v1/users") and "items" in expected_body:
        assert len(actual_body["items"]) == len(expected_body["items"])
        for exp_user, act_user in zip(expected_body["items"], actual_body["items"], strict=True):
            _assert_user_dto_matches(fixture_id, exp_user, act_user)
        if expected_body["next_after"] is None:
            assert actual_body["next_after"] is None
        else:
            cursor = actual_body["next_after"]
            assert isinstance(cursor, str) and _BASE64URL_RE.fullmatch(cursor)
            decoded_ts, decoded_uid = decode_cursor(cursor)
            assert (decoded_ts, str(decoded_uid)) == (
                _utc(expected_body["items"][-1]["created_at"]),
                expected_body["items"][-1]["id"],
            )
        return

    # 200 GET / PATCH /v1/users/{id}
    is_patch = req["method"] == "PATCH"
    _assert_user_dto_matches(
        fixture_id,
        expected_body,
        actual_body,
        dynamic_updated=is_patch,
        dynamic_deactivated=is_patch and expected_body["deactivated_at"] is not None,
    )

    if "expected_audit_event" in fixture:
        expected_audit = fixture["expected_audit_event"]
        with app.state.db_engine.connect() as conn:
            rows = conn.execute(select(AuditEvent)).mappings().all()
        matching = [row for row in rows if row["action"] == expected_audit["action"]]
        assert len(matching) == 1
        event = matching[0]
        assert event["actor_type"] == expected_audit["actor_type"]
        assert str(event["actor_id"]) == expected_audit["actor_id"]
        assert event["entity_type"] == expected_audit["entity_type"]
        assert event["entity_id"] == expected_audit["entity_id"]
        assert event["outcome"] == expected_audit["outcome"]
        assert event["request_id"] == req_id
        assert event["request_id"] != "client-supplied-123"
        assert event["detail_json"] == expected_audit["detail_json"]


def test_vendored_contract_manifest_hashes_and_complete_fixture_accounting() -> None:
    """Verify SOURCE_COMMIT, manifest SHA-256 digests, and complete replay/exclusion partition."""
    source_commit = (CONTRACT_DIR / "SOURCE_COMMIT").read_text(encoding="utf-8").strip()
    assert source_commit == EXPECTED_SOURCE_COMMIT

    manifest = json.loads((CONTRACT_DIR / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["contract_version"] == EXPECTED_CONTRACT_VERSION
    assert "PROPOSED" in manifest["status"]

    manifest_paths: set[str] = set()
    for entry in manifest["files"]:
        rel_path = entry["path"]
        manifest_paths.add(rel_path)
        file_path = CONTRACT_DIR / rel_path
        assert file_path.is_file(), f"Missing vendored contract file: {rel_path}"
        digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
        assert digest == entry["sha256"], f"SHA-256 mismatch on {rel_path}"

    disk_files = {
        p.relative_to(CONTRACT_DIR).as_posix()
        for p in CONTRACT_DIR.rglob("*")
        if p.is_file() and p.name not in {"manifest.json", "SOURCE_COMMIT", "CONFORMANCE.md"}
    }
    assert disk_files == manifest_paths

    all_fixture_ids = {p.stem for p in FIXTURES_DIR.glob("*.json")}
    assert len(all_fixture_ids) == 61

    replayed = REPLAYED_NON_DB_FIXTURE_IDS | REPLAYED_DB_FIXTURE_IDS
    excluded = set(EXCLUDED_FIXTURES)
    assert REPLAYED_NON_DB_FIXTURE_IDS.isdisjoint(REPLAYED_DB_FIXTURE_IDS)
    assert replayed.isdisjoint(excluded)
    assert replayed | excluded == all_fixture_ids

    for fid, reason in EXCLUDED_FIXTURES.items():
        assert reason.strip()
        assert _load_fixture(fid)["package"] == "P"

    for fid in replayed:
        data = _load_fixture(fid)
        assert data["contract_version"] == EXPECTED_CONTRACT_VERSION
        assert data["package"] in {"common", "L"}


@pytest.mark.parametrize("fixture_id", sorted(REPLAYED_NON_DB_FIXTURE_IDS))
def test_conformance_non_db_fixtures(fixture_id: str, tmp_path: Path) -> None:
    """Replay pure token/JWKS/CORS/syntactic-422/outage fixtures against the real app."""
    app = create_app(
        Settings(
            _env_file=None,
            env="test",
            database_url=f"sqlite:///{tmp_path / 'conformance.db'}",
            auth_issuer=ISSUER,
            auth_public_key=_SIGNING_PUB_PEM,
            cors_allowed_origins=["http://localhost:5173"],
        )
    )
    _replay_fixture(app, _load_fixture(fixture_id), seed_db=False)


@pytest.mark.parametrize("fixture_id", sorted(REPLAYED_DB_FIXTURE_IDS))
def test_conformance_db_fixtures_on_both_engines(fixture_id: str, migrated_db_url: str) -> None:
    """Replay every DB-backed common, Package L, and pending-accounts fixture on SQLite & PG17."""
    with _runtime_db_url(migrated_db_url) as (runtime_url, _):
        app = create_app(
            Settings(
                _env_file=None,
                env="test",
                database_url=runtime_url,
                auth_issuer=ISSUER,
                auth_public_key=_SIGNING_PUB_PEM,
                cors_allowed_origins=["http://localhost:5173"],
            )
        )
        _replay_fixture(app, _load_fixture(fixture_id), seed_db=True)


def test_patch_lifecycle_audit_records_new_version_on_both_engines(migrated_db_url: str) -> None:
    """Every PATCH lifecycle action persists detail_json == {'version': <new>} on both engines."""
    with _runtime_db_url(migrated_db_url) as (runtime_url, _):
        app = create_app(
            Settings(
                _env_file=None,
                env="test",
                database_url=runtime_url,
                auth_issuer=ISSUER,
                auth_public_key=_SIGNING_PUB_PEM,
            )
        )
        _seed_directory(app, "users-get-200-admin")
        admin_hdr = {"Authorization": f"Bearer {_mint_for_placeholder('admin-a')}"}
        target = DIRECTORY["researcher-r"].user_id

        with TestClient(app, raise_server_exceptions=False) as client:
            steps = (
                (
                    {"expected_version": 3, "display_name": "Researcher R Updated"},
                    "user.updated",
                    4,
                ),
                ({"expected_version": 4, "role": "operator"}, "user.role_changed", 5),
                ({"expected_version": 5, "is_active": False}, "user.deactivated", 6),
                ({"expected_version": 6, "is_active": True}, "user.reactivated", 7),
            )
            for payload, _expected_action, expected_version in steps:
                resp = client.patch(f"/v1/users/{target}", headers=admin_hdr, json=payload)
                assert resp.status_code == 200
                assert resp.json()["version"] == expected_version

        with app.state.db_engine.connect() as conn:
            rows = conn.execute(select(AuditEvent)).mappings().all()
        observed = [(row["action"], row["detail_json"]) for row in rows]
        assert observed == [
            ("user.updated", {"version": 4}),
            ("user.role_changed", {"version": 5}),
            ("user.deactivated", {"version": 6}),
            ("user.reactivated", {"version": 7}),
        ]


def test_audit_detail_validation_rejects_invalid_version_or_extra_keys() -> None:
    """_validate_detail enforces int >= 1 for version and rejects extra keys or non-PATCH use."""
    from app.services.account_audit import _validate_detail

    for action in ("user.updated", "user.role_changed", "user.deactivated", "user.reactivated"):
        _validate_detail(action, {"version": 2})  # type: ignore[arg-type]
        for bad_detail in (
            {"version": True},
            {"version": False},
            {"version": 0},
            {"version": -1},
            {"version": "2"},
            {"version": 1.5},
            {"version": 2, "extra": "nope"},
            {"extra": 1},
        ):
            with pytest.raises(ValueError):
                _validate_detail(action, bad_detail)  # type: ignore[arg-type]

    with pytest.raises(ValueError):
        _validate_detail("user.created", {"version": 1})


def test_conformance_enforces_exact_msg_on_specified_validation_errors() -> None:
    """Contract-specified validation messages (e.g. json_invalid) must match verbatim."""
    expected = _load_fixture("users-post-422-malformed-json")["response"]["body"]
    req_id = "req_0123456789abcdef0123456789abcdef"
    drifted = {
        "error": "validation_error",
        "message": "Request validation failed.",
        "request_id": req_id,
        "details": {"errors": [{"type": "json_invalid", "loc": ["body"], "msg": "Other text."}]},
    }
    with pytest.raises(AssertionError):
        _assert_error_envelope("users-post-422-malformed-json", expected, drifted, req_id, None)
