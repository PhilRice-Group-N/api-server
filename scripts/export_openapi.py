"""Export a stable snapshot of the routes currently implemented by the app."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from app.config import Settings
from app.main import create_app

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "openapi" / "v1.json"


def build_document() -> dict[str, Any]:
    """Build the checked-in OpenAPI document without relying on request state."""
    app = create_app(Settings(database_url="sqlite:///:memory:"))
    document = app.openapi()
    for path_item in document.get("paths", {}).values():
        for operation in path_item.values():
            if not isinstance(operation, dict):
                continue
            operation_id = operation.get("operationId")
            if operation_id:
                operation["operationId"] = operation_id
            operation["x-contract-maturity"] = "approved-foundation"
    document["info"]["x-contract-version"] = "v1-foundation/0.1.0"
    document["x-contract-scope"] = {
        "maturity": "partial-foundation",
        "notice": (
            "Contains only routes implemented in this repository. The WG-3 canonical route "
            "catalog and identity proposals are provisional; this is not the Gate 0 freeze."
        ),
    }
    return document


def render_document(document: dict[str, Any]) -> bytes:
    """Serialize deterministically: UTF-8, sorted keys, two spaces, trailing newline."""
    return (json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode(
        "utf-8"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the artifact is stale")
    args = parser.parse_args()
    rendered = render_document(build_document())
    if args.check:
        if not OUTPUT.exists() or OUTPUT.read_bytes() != rendered:
            raise SystemExit("openapi/v1.json is stale; run python -m scripts.export_openapi")
        return
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_bytes(rendered)


if __name__ == "__main__":
    main()
