"""Export a stable snapshot of the routes currently implemented by the app."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

from app.config import Settings
from app.main import create_app

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "openapi" / "v1.json"
CATALOG = ROOT / "fixtures" / "wg3" / "contract-catalog-v1.json"

ERROR_CODES = ("401", "403", "409", "422", "501", "503")


def _add_draft_contract(document: dict[str, Any]) -> None:
    """Pair live routes with non-executable route proposals in the WG-3 catalog."""
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    for route in catalog["canonical_routes"]:
        route["x-contract-status"] = "canonical-blueprint-draft"
    for route in catalog["identity_routes"]["routes"]:
        route["x-contract-status"] = "approved-m1-identity"
    for route in catalog["proposed_unapproved"]["od_b01_routes"]:
        route["x-contract-status"] = "proposed-unapproved-od-b01"
    for route in catalog["proposed_unapproved"]["adr007_routes"]:
        route["x-contract-status"] = "proposed-unapproved-adr007"
    document["components"].setdefault("securitySchemes", {}).update(
        {
            "DeviceID": {
                "type": "apiKey",
                "in": "header",
                "name": "X-Device-ID",
                "description": "Provisional device identity header; WG-3 draft only.",
            },
            "DeviceToken": {
                "type": "apiKey",
                "in": "header",
                "name": "X-Device-Token",
                "description": "Provisional device credential; never expose to browser clients.",
            },
        }
    )
    document["components"].setdefault("schemas", {})["DraftErrorEnvelope"] = {
        "type": "object",
        "required": ["error", "message", "request_id", "details"],
        "properties": {
            "error": {"type": "string"},
            "message": {"type": "string"},
            "request_id": {"type": "string", "pattern": "^req_[0-9a-f]{32}$"},
            "details": {"type": "object"},
        },
        "additionalProperties": False,
    }
    paths = document["paths"]
    routes = [
        (route, "canonical-blueprint-draft", "wg3-canonical-draft")
        for route in catalog["canonical_routes"]
    ] + [
        (route, "proposed-unapproved-adr007", "proposed-unapproved")
        for route in catalog["proposed_unapproved"]["adr007_routes"]
    ]
    for route, maturity, tag in routes:
        path_item = paths.setdefault(route["path"], {})
        method = route["method"].lower()
        if method in path_item:
            continue
        security = [{"HTTPBearer": []}]
        if route.get("auth") == "device":
            security = [{"DeviceID": [], "DeviceToken": []}]
        response_codes = {"200", "201", "202", *ERROR_CODES}
        responses: dict[str, Any] = {}
        for code in sorted(response_codes, key=int):
            if code in ERROR_CODES:
                responses[code] = {
                    "description": (
                        f"Safe error envelope; {route['gate']} gate behavior is provisional."
                    ),
                    "content": {
                        "application/json": {
                            "schema": {"$ref": "#/components/schemas/DraftErrorEnvelope"}
                        }
                    },
                }
            else:
                responses[code] = {
                    "description": "Provisional response example; not an executable route.",
                    "content": {
                        "application/json": {
                            "schema": {"type": "object", "additionalProperties": True}
                        }
                    },
                }
        operation = {
            "operationId": route["operation_id"],
            "summary": route["summary"],
            "description": (
                "Canonical blueprint route represented for consumer review. "
                "Not implemented by this checkout; no route freeze is implied."
            ),
            "tags": [tag],
            "security": security,
            "responses": responses,
            "x-contract-status": maturity,
            "x-required-roles": route["roles"],
            "x-gate": str(route["gate"]),
            "x-executable": False,
            "x-auth-before-gate": True,
        }
        if method in {"post", "put", "patch"}:
            operation["requestBody"] = {
                "required": True,
                "content": {
                    "application/json": {"schema": {"type": "object", "additionalProperties": True}}
                },
            }
        path_parameters = re.findall(r"\{([^}]+)}", route["path"])
        if path_parameters:
            operation["parameters"] = [
                {
                    "name": name,
                    "in": "path",
                    "required": True,
                    "schema": {"type": "string", "format": "uuid"},
                }
                for name in path_parameters
            ]
        path_item[method] = operation

    for path_item in paths.values():
        for operation in path_item.values():
            if not isinstance(operation, dict):
                continue
            path = operation.get("operationId", "")
            if path.startswith(("auth_me", "list_users", "link_user", "get_user", "patch_user")):
                operation["x-contract-status"] = "approved-m1-identity"
                operation["x-executable"] = True
            elif operation.get("x-contract-status") is None:
                operation["x-contract-status"] = "approved-foundation"
                operation["x-executable"] = True
    identity_roles = {
        ("/v1/auth/me", "get"): ["admin", "researcher", "operator", "evaluator"],
        ("/v1/users", "get"): ["admin"],
        ("/v1/users", "post"): ["admin"],
        ("/v1/users/{user_id}", "get"): ["admin"],
        ("/v1/users/{user_id}", "patch"): ["admin"],
    }
    for (path, method), roles in identity_roles.items():
        operation = paths[path][method]
        operation["security"] = [{"HTTPBearer": []}]
        operation["x-required-roles"] = roles
        operation["x-contract-status"] = "approved-m1-identity"
        for code in ERROR_CODES:
            operation.setdefault("responses", {}).setdefault(
                code,
                {
                    "description": "Standard safe API error envelope.",
                    "content": {
                        "application/json": {
                            "schema": {"$ref": "#/components/schemas/DraftErrorEnvelope"}
                        }
                    },
                },
            )
    document["x-proposed-unapproved"] = {
        "adr": "ADR-007 (documentation-and-architecture PR #15, open proposal)",
        "dashboard_issue": "web-dashboard#3 (S-1 chalkiness-first / estimated PNS fields)",
        "status": "proposed-unapproved",
        "note": "These consumer expectations are not approved API contract fields or routes.",
    }
    document["x-wg3-route-catalog"] = catalog

    def matches_template(template: str, path: str) -> bool:
        pattern = "/".join(
            "[^/]+" if part.startswith("{") and part.endswith("}") else re.escape(part)
            for part in template.split("/")
        )
        return re.fullmatch(pattern, path.split("?")[0]) is not None

    canonical_fixtures = json.loads(
        (ROOT / "fixtures/wg3/canonical-routes-v1.json").read_text(encoding="utf-8")
    )
    for fixture in canonical_fixtures["routes"]:
        for route in catalog["canonical_routes"]:
            if route["method"] == fixture["method"] and matches_template(
                route["path"], fixture["path"]
            ):
                operation = paths[route["path"]][route["method"].lower()]
                operation["x-consumer-request-example"] = fixture.get("request")
                operation["x-consumer-response-examples"] = fixture.get(
                    "responses", [fixture.get("response")]
                )
                break
    identity_fixtures = json.loads(
        (ROOT / "fixtures/wg3/identity-routes-v1.json").read_text(encoding="utf-8")
    )
    for fixture in identity_fixtures["fixtures"]:
        path = fixture["path"]
        if path.endswith("{user_id}"):
            path = "/v1/users/{user_id}"
        operation = paths[path][fixture["method"].lower()]
        operation["x-consumer-request-example"] = fixture.get("request")
        operation["x-consumer-response-examples"] = [fixture["response"]]
    document["components"]["schemas"].update(
        {
            "CanonicalKernelRecordV1Draft": json.loads(
                (ROOT / "fixtures/wg3/kernel-v1-schema-draft.json").read_text(encoding="utf-8")
            ),
            "RunQueued": {
                "type": "object",
                "required": ["status", "run_id", "job_id"],
                "properties": {
                    "status": {"const": "queued"},
                    "run_id": {"type": "string", "format": "uuid"},
                    "job_id": {"type": "string", "format": "uuid"},
                },
            },
            "RunRunning": {
                "type": "object",
                "required": ["status", "run_id", "attempt_count"],
                "properties": {
                    "status": {"const": "running"},
                    "run_id": {"type": "string", "format": "uuid"},
                    "attempt_count": {"type": "integer", "minimum": 1},
                },
            },
            "RunSucceeded": {
                "type": "object",
                "required": ["status", "run_id", "kernel_schema_version"],
                "properties": {
                    "status": {"const": "succeeded"},
                    "run_id": {"type": "string", "format": "uuid"},
                    "kernel_schema_version": {"const": "gv-kernel-v1.0"},
                },
            },
            "RunFailed": {
                "type": "object",
                "required": ["status", "run_id", "last_error_class", "last_error"],
                "properties": {
                    "status": {"const": "failed"},
                    "run_id": {"type": "string", "format": "uuid"},
                    "last_error_class": {"type": "string"},
                    "last_error": {"type": "string"},
                    "published_run_id": {"type": "null"},
                    "fallback_used": {"const": False},
                },
                "description": (
                    "Missing or checksum-mismatched model artifact fails the job; no run is "
                    "published and no fallback artifact is used."
                ),
            },
            "RunStatusDraft": {
                "oneOf": [
                    {"$ref": "#/components/schemas/RunQueued"},
                    {"$ref": "#/components/schemas/RunRunning"},
                    {"$ref": "#/components/schemas/RunSucceeded"},
                    {"$ref": "#/components/schemas/RunFailed"},
                ],
                "discriminator": {"propertyName": "status"},
                "x-contract-status": "canonical-blueprint-draft",
            },
            "RunKernelsPageDraft": {
                "type": "object",
                "required": ["items", "next_after"],
                "properties": {
                    "items": {
                        "type": "array",
                        "items": {"$ref": "#/components/schemas/CanonicalKernelRecordV1Draft"},
                    },
                    "next_after": {"type": ["string", "null"]},
                },
                "x-contract-status": "canonical-blueprint-draft",
            },
            "KernelSummaryProjection": {
                "type": "object",
                "required": ["kernel_id", "kernel_index", "r_chalk", "is_chalky_at_050"],
                "properties": {
                    "kernel_id": {"type": "string", "pattern": ".+:k[0-9]+$"},
                    "kernel_index": {"type": "integer", "minimum": 0},
                    "r_chalk": {"type": ["number", "null"], "minimum": 0, "maximum": 1},
                    "is_chalky_at_050": {"type": ["boolean", "null"]},
                },
                "additionalProperties": False,
                "x-contract-status": "canonical-blueprint-draft-projection",
            },
            "DashboardRunProjectionS1": {
                "type": "object",
                "properties": {
                    "count_chalky_pct": {"type": ["number", "null"]},
                    "mean_r_chalk": {"type": ["number", "null"]},
                    "estimated_pns_grade": {"type": ["string", "null"]},
                    "estimated": {"const": True},
                    "contract_status": {"const": "proposed-unapproved-ADR-007-S-1"},
                },
                "additionalProperties": False,
                "x-contract-status": "proposed-unapproved-adr007",
            },
        }
    )
    m1_schemas = {
        "AuthMeResponse",
        "ErrorEnvelope",
        "LinkUserRequest",
        "UpdateUserRequest",
        "UserCreatedResponse",
        "UserPageResponse",
        "UserResponse",
    }
    for name, schema in document["components"]["schemas"].items():
        if name in m1_schemas:
            schema["x-contract-status"] = "approved-m1-identity"
        elif name == "HealthResponse":
            schema["x-contract-status"] = "approved-foundation"
        elif isinstance(schema, dict):
            schema.setdefault("x-contract-status", "canonical-blueprint-draft")
    document["paths"]["/v1/runs"]["post"]["responses"]["202"]["content"]["application/json"][
        "schema"
    ] = {"$ref": "#/components/schemas/RunQueued"}
    document["paths"]["/v1/runs/{run_id}"]["get"]["responses"]["200"]["content"][
        "application/json"
    ]["schema"] = {"$ref": "#/components/schemas/RunStatusDraft"}
    document["paths"]["/v1/runs/{run_id}/kernels"]["get"]["responses"]["200"]["content"][
        "application/json"
    ]["schema"] = {"$ref": "#/components/schemas/RunKernelsPageDraft"}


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
            operation["x-contract-status"] = "approved-foundation"
    document["info"]["version"] = "v1-draft/0.2.0"
    document["info"]["description"] = (
        "Issue #12 parallel-start draft: live M1 identity API plus non-executable route "
        "proposals. Not frozen; Gate 0 has not passed."
    )
    document["info"]["x-contract-version"] = "v1-draft/0.2.0"
    _add_draft_contract(document)
    document["x-contract-scope"] = {
        "maturity": "proposed",
        "notice": (
            "Live FastAPI routes are combined with explicitly non-executable WG-3 canonical "
            "draft operations. Issue #12 remains proposed; this is not a freeze or Gate 0 pass."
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
