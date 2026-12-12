"""Pure normalization for the provisional edge sync digest."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from uuid import UUID

from app.core_adapter.sync_json import canonical_json_bytes


def _normalize(value: object) -> object:
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, datetime):
        utc = value.astimezone(UTC)
        return utc.isoformat(timespec="microseconds" if utc.microsecond else "seconds").replace(
            "+00:00", "Z"
        )
    if isinstance(value, dict):
        return {key: _normalize(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_normalize(item) for item in value]
    if isinstance(value, float):
        raise ValueError("Floats are forbidden in edge sync payloads.")
    return value


def canonical_event(event_type: str, payload: dict[str, object]) -> bytes:
    return canonical_json_bytes({"event_type": event_type, "payload": _normalize(payload)})


def canonical_payload(payload: dict[str, object]) -> bytes:
    return canonical_json_bytes(_normalize(payload))


def event_digest(event_type: str, payload: dict[str, object]) -> str:
    return hashlib.sha256(canonical_event(event_type, payload)).hexdigest()
