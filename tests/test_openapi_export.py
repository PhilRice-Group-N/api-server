"""Deterministic OpenAPI artifact checks for the implemented foundation surface."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from scripts.export_openapi import OUTPUT, build_document, render_document


def test_pinned_openapi_matches_live_app() -> None:
    assert OUTPUT.read_bytes() == render_document(build_document())


def test_openapi_artifact_is_valid_json_and_marks_scope() -> None:
    document = json.loads(OUTPUT.read_text(encoding="utf-8"))
    assert document["openapi"].startswith("3.")
    assert document["x-contract-scope"]["maturity"] == "partial-foundation"
    assert "/v1/health" in document["paths"]


def test_draft_catalog_preserves_canonical_route_inventory() -> None:
    path = Path(__file__).resolve().parents[1] / "fixtures/wg3/contract-catalog-v1.json"
    catalog = json.loads(path.read_text(encoding="utf-8"))
    assert catalog["maturity"] == "provisional-draft"
    assert len(catalog["canonical_routes"]) == 11
    assert catalog["gate0"] == "pending"


def test_digest_vector_matches_canonical_json() -> None:
    path = Path(__file__).resolve().parents[1] / "fixtures/wg3/digest-vectors-v1.json"
    vectors = json.loads(path.read_text(encoding="utf-8"))
    for vector in vectors["vectors"]:
        canonical = json.dumps(
            vector["value"], ensure_ascii=False, sort_keys=True, separators=(",", ":")
        )
        assert canonical == vector["canonical_json"]
        assert hashlib.sha256(canonical.encode("utf-8")).hexdigest() == vector["sha256"]
