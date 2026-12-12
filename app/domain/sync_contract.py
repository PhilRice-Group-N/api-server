"""Pure normalization for the provisional edge sync digest."""

from __future__ import annotations

import hashlib
import json
import math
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
    if event_type == "analysis_run_upload":
        return _run_canonical({"event_type": event_type, "payload": payload})
    return canonical_json_bytes({"event_type": event_type, "payload": _normalize(payload)})


def canonical_payload(
    payload: dict[str, object], *, event_type: str = "capture_pair_upload"
) -> bytes:
    if event_type == "analysis_run_upload":
        return _run_canonical(payload)
    return canonical_json_bytes(_normalize(payload))


def _run_canonical(value: object) -> bytes:
    def default(item: object) -> str:
        if isinstance(item, UUID):
            return str(item)
        if isinstance(item, datetime):
            return _normalize(item)
        raise TypeError("Unsupported run payload value")

    def finite(item: object) -> None:
        if isinstance(item, float) and not math.isfinite(item):
            raise ValueError("Run payload numbers must be finite")
        if isinstance(item, dict):
            for child in item.values():
                finite(child)
        elif isinstance(item, list):
            for child in item:
                finite(child)

    finite(value)
    return json.dumps(
        value,
        default=default,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def event_digest(event_type: str, payload: dict[str, object]) -> str:
    return hashlib.sha256(canonical_event(event_type, payload)).hexdigest()
