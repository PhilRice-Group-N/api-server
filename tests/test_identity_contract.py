"""Tests for the framework-independent M1 Package L interface."""

from __future__ import annotations

import ast
import sys
from dataclasses import is_dataclass, replace
from datetime import UTC, datetime, timedelta, timezone
from inspect import Parameter, signature
from pathlib import Path
from typing import get_args, get_type_hints
from uuid import UUID

import pytest

from app.domain import identity_contract as contract

USER_ID = UUID("3f6c1a2e-8b4d-4c1e-9a7f-2d5e6b7c8a90")
NOW = datetime(2026, 12, 4, tzinfo=UTC)
USER = contract.UserRecord(
    id=USER_ID,
    auth_user_id=UUID("a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"),
    display_name="Test user",
    role="admin",
    is_active=True,
    creation_source="bootstrap",
    bootstrap_slot=1,
    created_by_user_id=None,
    created_at=NOW,
    updated_at=NOW,
    deactivated_at=None,
    deactivated_by_user_id=None,
    version=1,
)
AUDIT_EVENT = contract.AuditEventRecord(
    id=UUID("4a6c8e0f-2b4d-4f6a-88c0-9e1b3d5f7a2c"),
    occurred_at=NOW,
    actor_type="system",
    actor_id=None,
    action="system.bootstrap_admin",
    entity_type="user",
    entity_id=str(USER_ID),
    outcome="success",
    request_id=None,
    detail=None,
)


def test_contract_dataclasses_are_frozen_and_slotted() -> None:
    records = {
        record
        for record in vars(contract).values()
        if isinstance(record, type) and is_dataclass(record)
    }

    assert records == {
        contract.UserRecord,
        contract.UserChanges,
        contract.PageQuery,
        contract.Page,
        contract.VerifiedToken,
        contract.Principal,
        contract.DevicePrincipal,
        contract.AuditEventRecord,
        contract.ProviderIdentity,
        contract.ProviderLookup,
        contract.ProviderIdentitySummary,
        contract.ProviderUserPage,
    }
    for record in records:
        assert record.__dataclass_params__.frozen
        assert "__slots__" in vars(record)


@pytest.mark.parametrize(
    ("record", "field"),
    [
        (USER, "created_at"),
        (USER, "updated_at"),
        (USER, "deactivated_at"),
        (contract.PageQuery(limit=10, after=(NOW, USER_ID)), "after"),
        (contract.Page(items=(USER,), next_after=(NOW, USER_ID)), "next_after"),
        (contract.VerifiedToken(USER_ID, "synthetic-session", NOW), "expires_at"),
        (AUDIT_EVENT, "occurred_at"),
    ],
)
@pytest.mark.parametrize("tz", [None, timezone(timedelta(hours=1))], ids=["naive", "non-utc"])
def test_contract_rejects_non_utc_datetimes(
    record: object, field: str, tz: timezone | None
) -> None:
    timestamp = NOW.replace(tzinfo=tz)
    value = (timestamp, USER_ID) if field in {"after", "next_after"} else timestamp

    with pytest.raises(ValueError, match="aware UTC"):
        replace(record, **{field: value})


@pytest.mark.parametrize(
    ("alias", "expected"),
    [
        (contract.Role, {"admin", "researcher", "operator", "evaluator"}),
        (contract.CreationSource, {"bootstrap", "admin", "recovery"}),
        (contract.ActorType, {"user", "device", "system"}),
        (contract.AuditOutcome, {"success", "denied", "error"}),
        (
            contract.AuditAction,
            {
                "user.created",
                "user.updated",
                "user.role_changed",
                "user.deactivated",
                "user.reactivated",
                "user.link_failed",
                "system.bootstrap_admin",
                "system.admin_recovered",
                "system.admin_deactivated_by_recovery",
                "auth.account_not_provisioned",
                "auth.account_inactive",
                "authz.forbidden",
                "device.registered",
                "device.retired",
                "device.credential_issued",
                "device.credential_revoked",
                "device.auth_failed",
            },
        ),
        (
            contract.ProviderOutcome,
            {"verified", "absent", "rejected", "inconclusive", "unavailable"},
        ),
        (
            contract.TokenFailureReason,
            {"missing", "malformed", "expired", "invalid", "keys_unavailable"},
        ),
    ],
)
def test_contract_literal_values(alias: object, expected: set[str]) -> None:
    assert set(get_args(alias)) == expected


def test_user_update_requires_keyword_only_actor_attribution() -> None:
    update = contract.UserRepository.update_if_version
    parameters = signature(update).parameters

    assert list(parameters) == [
        "self",
        "user_id",
        "expected_version",
        "changes",
        "now",
        "actor_user_id",
    ]
    actor = parameters["actor_user_id"]
    assert actor.kind is Parameter.KEYWORD_ONLY
    assert actor.default is Parameter.empty
    assert get_type_hints(update)["actor_user_id"] == UUID | None


def test_contract_imports_only_standard_library() -> None:
    tree = ast.parse(Path(contract.__file__).read_text(encoding="utf-8"))

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] in sys.stdlib_module_names
        if isinstance(node, ast.ImportFrom):
            assert node.level == 0
            assert node.module is not None
            assert node.module.split(".")[0] in sys.stdlib_module_names
