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

ERROR_CODES = ("400", "401", "403", "404", "409", "413", "415", "422", "501", "503")

DRAFT_SUCCESSES = {
    "draft_create_session": ("201",),
    "draft_upload_pair": ("201",),
    "draft_enqueue_run": ("202",),
    "draft_get_run": ("200",),
    "draft_list_run_kernels": ("200",),
    "draft_run_sweep": ("200",),
    "draft_get_blinded_task": ("200",),
    "draft_submit_evaluation": ("201",),
    "draft_edge_sync": ("200", "201"),
    "draft_list_benchmarks": ("200",),
    "draft_export_run": ("200",),
}
DRAFT_ERRORS = {
    "draft_create_session": ("400", "401", "403", "409", "422", "501", "503"),
    "draft_upload_pair": ("400", "401", "403", "404", "409", "413", "415", "422", "501", "503"),
    "draft_enqueue_run": ("400", "401", "403", "404", "409", "422", "501", "503"),
    "draft_get_run": ("401", "403", "404", "501", "503"),
    "draft_list_run_kernels": ("400", "401", "403", "404", "501", "503"),
    "draft_run_sweep": ("400", "401", "403", "404", "422", "501", "503"),
    "draft_get_blinded_task": ("401", "403", "404", "501", "503"),
    "draft_submit_evaluation": ("400", "401", "403", "404", "409", "422", "501", "503"),
    "draft_edge_sync": ("400", "401", "403", "409", "422", "501", "503"),
    "draft_list_benchmarks": ("401", "403", "501", "503"),
    "draft_export_run": ("400", "401", "403", "404", "422", "501", "503"),
}

DRAFT_DTO_SCHEMAS: dict[str, dict[str, Any]] = {
    "SessionCreateRequestDraft": {
        "type": "object",
        "required": ["sample_id", "capture_source", "started_at"],
        "properties": {
            "session_id": {"type": ["string", "null"], "format": "uuid"},
            "sample_id": {"type": "string", "format": "uuid"},
            "device_id": {"type": ["string", "null"], "format": "uuid"},
            "cultivar_id": {"type": ["string", "null"], "format": "uuid"},
            "capture_source": {"type": "string"},
            "started_at": {"type": "string", "format": "date-time"},
            "notes": {"type": ["string", "null"]},
        },
        "additionalProperties": False,
    },
    "SessionCreateResponseDraft": {
        "type": "object",
        "required": ["session_id", "status"],
        "properties": {
            "session_id": {"type": "string", "format": "uuid"},
            "status": {"const": "created"},
        },
        "additionalProperties": False,
    },
    "PairUploadRequestDraft": {
        "type": "object",
        "required": ["rgb", "nir", "metadata"],
        "properties": {
            "rgb": {"type": "string", "format": "binary"},
            "nir": {"type": "string", "format": "binary"},
            "metadata": {"type": "string", "contentMediaType": "application/json"},
        },
        "additionalProperties": False,
    },
    "PairUploadResponseDraft": {
        "type": "object",
        "required": ["image_pair_id", "qc_status"],
        "properties": {
            "image_pair_id": {"type": "string", "format": "uuid"},
            "qc_status": {"type": "string"},
        },
        "additionalProperties": False,
    },
    "RunEnqueueRequestDraft": {
        "type": "object",
        "required": [
            "idempotency_key",
            "image_pair_id",
            "model_artifact_id",
            "quantification_paradigm",
            "runtime_config",
        ],
        "properties": {
            "idempotency_key": {"type": "string", "minLength": 1},
            "image_pair_id": {"type": "string", "format": "uuid"},
            "model_artifact_id": {"type": "string", "format": "uuid"},
            "quantification_paradigm": {
                "enum": ["paradigm_1_end_to_end", "paradigm_2_modular_nir"]
            },
            "runtime_config": {"type": "object"},
            "calibration_profile_id": {"type": ["string", "null"], "format": "uuid"},
            "parent_masks_source_run_id": {"type": ["string", "null"], "format": "uuid"},
        },
        "additionalProperties": False,
    },
    "SweepResponseDraft": {
        "type": "object",
        "required": ["read_only", "stored_operational_threshold", "points"],
        "properties": {
            "read_only": {"const": True},
            "stored_operational_threshold": {"const": 0.5},
            "points": {
                "type": "array",
                "items": {
                    "type": "object",
                    "required": ["threshold", "count_chalky_pct"],
                    "properties": {
                        "threshold": {"type": "number", "minimum": 0, "maximum": 1},
                        "count_chalky_pct": {
                            "type": ["number", "null"],
                            "minimum": 0,
                            "maximum": 100,
                        },
                    },
                    "additionalProperties": False,
                },
            },
        },
        "additionalProperties": False,
    },
    "ExportJSONResponseDraft": {
        "type": "object",
        "required": ["manifest", "kernels"],
        "properties": {
            "manifest": {
                "type": "object",
                "required": ["run_id"],
                "properties": {"run_id": {"type": "string", "format": "uuid"}},
                "additionalProperties": False,
            },
            "kernels": {
                "type": "array",
                "items": {"$ref": "#/components/schemas/CanonicalKernelRecordV1Draft"},
            },
        },
        "additionalProperties": False,
    },
    "BlindedTaskResponseDraft": {
        "type": "object",
        "required": ["assignment_id", "image_pair_id", "ai_labels_hidden"],
        "properties": {
            "assignment_id": {"type": "string", "format": "uuid"},
            "image_pair_id": {"type": "string", "format": "uuid"},
            "ai_labels_hidden": {"const": True},
        },
        "additionalProperties": False,
    },
    "EvaluationSubmissionRequestDraft": {
        "type": "object",
        "required": [
            "assignment_id",
            "reference_kernel_id",
            "judgment",
            "annotation_version",
            "chalk_mask_status",
        ],
        "properties": {
            "assignment_id": {"type": "string", "format": "uuid"},
            "reference_kernel_id": {"type": "string", "format": "uuid"},
            "judgment": {"type": "string"},
            "annotation_version": {"type": "string"},
            "chalk_mask_status": {"type": "string"},
            "chalk_mask_rle": {"type": ["object", "null"]},
            "grain_mask_rle": {"type": ["object", "null"]},
        },
        "additionalProperties": False,
    },
    "EvaluationSubmissionResponseDraft": {
        "type": "object",
        "required": ["submission_id", "ai_labels_hidden"],
        "properties": {
            "submission_id": {"type": "string", "format": "uuid"},
            "ai_labels_hidden": {"const": True},
        },
        "additionalProperties": False,
    },
    "EdgeSyncRequestDraft": {
        "type": "object",
        "required": [
            "event_type",
            "idempotency_key",
            "payload_sha256",
            "image_pair_id",
            "run_id",
            "assets",
            "payload",
        ],
        "properties": {
            "event_type": {"type": "string"},
            "idempotency_key": {"type": "string", "minLength": 1},
            "payload_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            "image_pair_id": {"type": ["string", "null"], "format": "uuid"},
            "run_id": {"type": ["string", "null"], "format": "uuid"},
            "assets": {
                "type": "array",
                "items": {
                    "type": "object",
                    "required": ["role", "sha256"],
                    "properties": {
                        "role": {"type": "string"},
                        "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                    },
                    "additionalProperties": False,
                },
            },
            "payload": {"type": "object"},
        },
        "additionalProperties": False,
    },
    "EdgeSyncResponseDraft": {
        "type": "object",
        "required": [
            "status",
            "receipt_id",
            "device_id",
            "idempotency_key",
            "payload_sha256",
            "image_pair_id",
            "run_id",
            "durable_commit_verified",
            "assets_checksum_verified",
        ],
        "properties": {
            "status": {"enum": ["committed", "acknowledged_replay"]},
            "receipt_id": {"type": "string", "format": "uuid"},
            "device_id": {"type": "string", "format": "uuid"},
            "idempotency_key": {"type": "string", "minLength": 1},
            "payload_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            "image_pair_id": {"type": ["string", "null"], "format": "uuid"},
            "run_id": {"type": ["string", "null"], "format": "uuid"},
            "durable_commit_verified": {"const": True},
            "assets_checksum_verified": {"const": True},
        },
        "additionalProperties": False,
    },
    "BenchmarkRecordDraft": {
        "type": "object",
        "required": [
            "model_family",
            "model_arm",
            "quantification_paradigm",
            "seed",
            "stratum",
            "metrics",
        ],
        "properties": {
            "model_family": {"type": "string"},
            "model_arm": {"type": "string"},
            "quantification_paradigm": {"type": "string"},
            "seed": {"type": "integer"},
            "stratum": {"type": "string"},
            "metrics": {"type": "object", "additionalProperties": {"type": ["number", "null"]}},
        },
        "additionalProperties": False,
    },
    "BenchmarksResponseDraft": {
        "type": "object",
        "required": ["items", "contract_status"],
        "properties": {
            "items": {
                "type": "array",
                "items": {"$ref": "#/components/schemas/BenchmarkRecordDraft"},
            },
            "contract_status": {"const": "canonical-blueprint-draft"},
        },
        "additionalProperties": False,
    },
    "RunListQueryDraft": {
        "type": "object",
        "properties": {
            "after": {"type": ["string", "null"]},
            "limit": {"type": "integer", "minimum": 1, "maximum": 1000},
            "sample_id": {"type": "string", "format": "uuid"},
            "image_pair_id": {"type": "string", "format": "uuid"},
            "model_artifact_id": {"type": "string", "format": "uuid"},
            "job_status": {"enum": ["queued", "running", "succeeded", "failed"]},
        },
        "additionalProperties": False,
    },
    "RunsPageDraft": {
        "type": "object",
        "required": ["items", "next_after"],
        "properties": {
            "items": {"type": "array", "items": {"$ref": "#/components/schemas/RunStatusDraft"}},
            "next_after": {"type": ["string", "null"]},
        },
        "additionalProperties": False,
    },
}

DRAFT_REQUEST_SCHEMA = {
    "draft_create_session": "SessionCreateRequestDraft",
    "draft_upload_pair": "PairUploadRequestDraft",
    "draft_enqueue_run": "RunEnqueueRequestDraft",
    "draft_submit_evaluation": "EvaluationSubmissionRequestDraft",
    "draft_edge_sync": "EdgeSyncRequestDraft",
}
DRAFT_RESPONSE_SCHEMAS = {
    "draft_create_session": {"201": "SessionCreateResponseDraft"},
    "draft_upload_pair": {"201": "PairUploadResponseDraft"},
    "draft_run_sweep": {"200": "SweepResponseDraft"},
    "draft_export_run": {"200": "ExportJSONResponseDraft"},
    "draft_get_blinded_task": {"200": "BlindedTaskResponseDraft"},
    "draft_submit_evaluation": {"201": "EvaluationSubmissionResponseDraft"},
    "draft_edge_sync": {"200": "EdgeSyncResponseDraft", "201": "EdgeSyncResponseDraft"},
    "draft_list_benchmarks": {"200": "BenchmarksResponseDraft"},
    "proposal_list_runs": {"200": "RunsPageDraft"},
}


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
    document["components"]["schemas"].update(DRAFT_DTO_SCHEMAS)
    paths = document["paths"]
    routes = [
        (route, "canonical-blueprint-draft", "wg3-canonical-draft")
        for route in catalog["canonical_routes"]
    ] + [
        (route, "proposed-unapproved-adr007", "proposed-unapproved")
        for route in catalog["proposed_unapproved"]["adr007_routes"]
    ]
    run_list_catalog_entry = next(
        route
        for route in catalog["proposed_unapproved"]["od_b01_routes"]
        if route["method"] == "GET" and route["path"] == "/v1/runs"
    )
    routes.append(
        (
            {
                **run_list_catalog_entry,
                "operation_id": "proposal_list_runs",
                "summary": "List runs with filters",
                "gate": 1,
                "auth": "human",
            },
            "proposed-unapproved-od-b01",
            "proposed-unapproved",
        )
    )
    for route, maturity, tag in routes:
        path_item = paths.setdefault(route["path"], {})
        method = route["method"].lower()
        if method in path_item:
            continue
        security = [{"HTTPBearer": []}]
        if route.get("auth") == "device":
            security = [{"DeviceID": [], "DeviceToken": []}]
        elif route.get("auth") == "human_or_device":
            security = [{"HTTPBearer": []}, {"DeviceID": [], "DeviceToken": []}]
        operation_id = route["operation_id"]
        default_success = ("200",) if operation_id.startswith("proposal_list") else ("201",)
        response_codes = {
            *DRAFT_SUCCESSES.get(operation_id, default_success),
            *DRAFT_ERRORS.get(operation_id, ("401", "403", "404", "422", "501", "503")),
        }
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
                + (
                    " Device credentials are scoped to sessions owned by the authenticated device."
                    if route.get("auth") == "human_or_device"
                    else ""
                )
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
            schema_name = DRAFT_REQUEST_SCHEMA.get(operation_id)
            body_schema = (
                {"$ref": f"#/components/schemas/{schema_name}"}
                if schema_name
                else {"type": "object", "additionalProperties": True}
            )
            body_type = "application/json"
            if operation_id == "draft_upload_pair":
                body_type = "multipart/form-data"
            operation["requestBody"] = {
                "required": True,
                "content": {body_type: {"schema": body_schema}},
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
        query_parameters = {
            "draft_run_sweep": [("min", "number"), ("max", "number"), ("step", "number")],
            "draft_export_run": [("format", "string")],
            "draft_list_run_kernels": [("after", "string"), ("view", "string")],
        }.get(operation_id, [])
        if operation_id == "proposal_list_runs":
            query_parameters = [
                ("after", "string"),
                ("limit", "integer"),
                ("sample_id", "string"),
                ("image_pair_id", "string"),
                ("model_artifact_id", "string"),
                ("job_status", "string"),
            ]
            operation["x-request-query-schema"] = {"$ref": "#/components/schemas/RunListQueryDraft"}
        for name, kind in query_parameters:
            parameter = {
                "name": name,
                "in": "query",
                "required": name != "after" and operation_id != "proposal_list_runs",
                "schema": {"type": kind},
            }
            if name == "format":
                parameter["schema"]["enum"] = ["json", "csv"]
            if name == "view":
                parameter["schema"]["enum"] = ["full", "summary"]
            if operation_id == "proposal_list_runs" and name == "job_status":
                parameter["schema"]["enum"] = ["queued", "running", "succeeded", "failed"]
            operation.setdefault("parameters", []).append(parameter)
        for code, schema_name in DRAFT_RESPONSE_SCHEMAS.get(operation_id, {}).items():
            responses[code]["content"]["application/json"]["schema"] = {
                "$ref": f"#/components/schemas/{schema_name}"
            }
        if operation_id == "draft_export_run":
            responses["200"]["content"]["text/csv"] = {"schema": {"type": "string"}}
        if operation_id == "proposal_list_runs":
            operation["x-consumer-query-example"] = json.loads(
                (ROOT / "fixtures/wg3/run-list-v1.json").read_text(encoding="utf-8")
            )["query"]
            operation["responses"]["200"]["content"]["application/json"]["schema"] = {
                "$ref": "#/components/schemas/RunsPageDraft"
            }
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
                operation["x-contract-status"] = "implemented-provisional"
                operation["x-executable"] = True
    paths["/v1/health"]["get"]["x-contract-status"] = "approved-foundation"
    paths["/v1/health"]["get"]["x-executable"] = True
    identity_roles = {
        ("/v1/auth/me", "get"): ["admin", "researcher", "operator", "evaluator"],
        ("/v1/users", "get"): ["admin"],
        ("/v1/users", "post"): ["admin"],
        ("/v1/users/{user_id}", "get"): ["admin"],
        ("/v1/users/{user_id}", "patch"): ["admin"],
    }
    for (path, method), roles in identity_roles.items():
        operation = paths[path][method]
        operation["x-required-roles"] = roles
        operation["x-contract-status"] = "approved-m1-identity"
        identity_errors = {
            ("/v1/auth/me", "get"): ("401", "403", "503"),
            ("/v1/users", "get"): ("401", "403", "422", "503"),
            ("/v1/users", "post"): ("400", "401", "403", "409", "422", "503"),
            ("/v1/users/{user_id}", "get"): ("401", "403", "404", "503"),
            ("/v1/users/{user_id}", "patch"): ("400", "401", "403", "404", "409", "422", "503"),
        }[(path, method)]
        for code in identity_errors:
            operation.setdefault("responses", {})[code] = {
                "description": "Standard M1 safe API error envelope.",
                "content": {
                    "application/json": {"schema": {"$ref": "#/components/schemas/ErrorEnvelope"}}
                },
            }
        operation["responses"]["422"] = {
            "description": "Request validation failed; details use the safe M1 envelope.",
            "content": {
                "application/json": {"schema": {"$ref": "#/components/schemas/ErrorEnvelope"}}
            },
        }
    document["x-proposed-unapproved"] = {
        "adr": "ADR-007 (documentation-and-architecture PR #15, merged; ADR remains proposed)",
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
                if operation.get("x-executable") is True:
                    break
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
                "required": ["job_status", "run_id", "job_id"],
                "properties": {
                    "job_status": {"const": "queued"},
                    "run_id": {"type": "string", "format": "uuid"},
                    "job_id": {"type": "string", "format": "uuid"},
                },
            },
            "RunRunning": {
                "type": "object",
                "required": ["job_status", "run_id", "attempt_count"],
                "properties": {
                    "job_status": {"const": "running"},
                    "run_id": {"type": "string", "format": "uuid"},
                    "attempt_count": {"type": "integer", "minimum": 1},
                },
            },
            "RunSucceeded": {
                "type": "object",
                "required": [
                    "job_status",
                    "run_id",
                    "kernel_schema_version",
                    "provenance",
                    "count_chalky_pct",
                    "mean_r_chalk",
                    "area_weighted_chalky_pct",
                    "official_gravimetric_chalky_pct",
                ],
                "properties": {
                    "job_status": {"const": "succeeded"},
                    "run_id": {"type": "string", "format": "uuid"},
                    "kernel_schema_version": {"const": "gv-kernel-v1.0"},
                    "provenance": {"type": "object"},
                    "count_chalky_pct": {"type": ["number", "null"]},
                    "mean_r_chalk": {"type": ["number", "null"]},
                    "area_weighted_chalky_pct": {"type": ["number", "null"]},
                    "official_gravimetric_chalky_pct": {"type": "null"},
                },
            },
            "RunFailed": {
                "type": "object",
                "required": ["job_status", "run_id", "last_error_class", "last_error"],
                "properties": {
                    "job_status": {"const": "failed"},
                    "run_id": {"type": "string", "format": "uuid"},
                    "last_error_class": {"type": "string"},
                    "last_error": {"type": "string"},
                    "published_run_id": {
                        "type": "null",
                        "description": "Proposed addition; absent from the approved blueprint.",
                    },
                    "fallback_used": {
                        "const": False,
                        "description": "Proposed addition; absent from the approved blueprint.",
                    },
                },
                "x-proposed-fields": ["published_run_id", "fallback_used"],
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
                "discriminator": {"propertyName": "job_status"},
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
            "RunKernelSummariesPageDraft": {
                "type": "object",
                "required": ["items", "next_after"],
                "properties": {
                    "items": {
                        "type": "array",
                        "items": {"$ref": "#/components/schemas/KernelSummaryProjection"},
                    },
                    "next_after": {"type": ["string", "null"]},
                },
                "x-contract-status": "canonical-blueprint-draft-projection",
            },
            "KernelSummaryProjection": {
                "type": "object",
                "required": [
                    "kernel_id",
                    "kernel_index",
                    "r_chalk",
                    "is_chalky_at_050",
                    "is_exact_zero",
                    "is_borderline_040_060",
                    "exploratory_severity_band",
                    "grain_pixels",
                    "chalky_pixels",
                    "chalky_component_count",
                    "measurement_validity",
                    "invalid_reason",
                    "grain_class",
                    "is_eligible_for_chalkiness",
                    "registration_status",
                    "registration_residual_px",
                    "residual_measurement_source",
                    "ecc_correlation",
                    "calibration_valid",
                    "px_per_mm",
                    "length_mm",
                    "width_mm",
                    "confidence_grain",
                    "confidence_chalky",
                ],
                "properties": {
                    "kernel_id": {"type": "string", "pattern": ".+:k[0-9]+$"},
                    "kernel_index": {"type": "integer", "minimum": 0},
                    "r_chalk": {"type": ["number", "null"], "minimum": 0, "maximum": 1},
                    "is_chalky_at_050": {"type": ["boolean", "null"]},
                    "is_exact_zero": {"type": ["boolean", "null"]},
                    "is_borderline_040_060": {"type": ["boolean", "null"]},
                    "exploratory_severity_band": {"type": ["string", "null"]},
                    "grain_pixels": {"type": ["integer", "null"]},
                    "chalky_pixels": {"type": ["integer", "null"]},
                    "chalky_component_count": {"type": ["integer", "null"]},
                    "measurement_validity": {"type": "string"},
                    "invalid_reason": {"type": ["string", "null"]},
                    "grain_class": {"type": "string"},
                    "is_eligible_for_chalkiness": {"type": "boolean"},
                    "registration_status": {"type": "string"},
                    "registration_residual_px": {"type": ["number", "null"]},
                    "residual_measurement_source": {"type": ["string", "null"]},
                    "ecc_correlation": {"type": ["number", "null"], "minimum": -1, "maximum": 1},
                    "calibration_valid": {"type": "boolean"},
                    "px_per_mm": {"type": ["number", "null"]},
                    "length_mm": {"type": ["number", "null"]},
                    "width_mm": {"type": ["number", "null"]},
                    "confidence_grain": {"type": ["number", "null"]},
                    "confidence_chalky": {"type": ["number", "null"]},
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
    document["paths"]["/v1/runs/{run_id}/kernels"]["get"]["responses"]["200"]["content"][
        "application/json"
    ]["schema"] = {"$ref": "#/components/schemas/RunKernelsPageDraft"}
    kernel_operation = document["paths"]["/v1/runs/{run_id}/kernels"]["get"]
    kernel_operation["responses"]["200"]["content"]["application/json"]["schema"] = {
        "anyOf": [
            {"$ref": "#/components/schemas/RunKernelsPageDraft"},
            {"$ref": "#/components/schemas/RunKernelSummariesPageDraft"},
        ]
    }


def build_document() -> dict[str, Any]:
    """Build the checked-in OpenAPI document without relying on request state."""
    app = create_app(Settings(database_url="sqlite:///:memory:"))
    document = app.openapi()
    for path_item in document.get("paths", {}).values():
        for operation in path_item.values():
            if not isinstance(operation, dict):
                continue
            operation["x-contract-status"] = "implemented-provisional"
            operation["x-executable"] = True
    document["paths"]["/v1/health"]["get"]["x-contract-status"] = "approved-foundation"
    document["info"]["version"] = "v1-draft/0.3.0"
    document["info"]["description"] = (
        "Issue #12 parallel-start draft: live M1 identity API plus non-executable route "
        "proposals. Not frozen; Gate 0 has not passed."
    )
    document["info"]["x-contract-version"] = "v1-draft/0.3.0"
    _add_draft_contract(document)
    evaluation_roles = {
        ("/v1/evaluator/tasks/{pair_id}/blinded", "get"): ["evaluator"],
        ("/v1/evaluator/assets/{assignment_id}/{kind}", "get"): ["evaluator"],
        ("/v1/evaluator/submissions", "post"): ["evaluator"],
        ("/v1/evaluator/adjudications/{assignment_id}/{reference_kernel_id}", "get"): ["evaluator"],
        ("/v1/evaluator/adjudications", "post"): ["evaluator"],
        ("/v1/evaluation/reference-kernels", "post"): ["admin", "researcher"],
        ("/v1/evaluation/assignments", "post"): ["admin", "researcher"],
        ("/v1/evaluation/agreement", "get"): ["admin", "researcher"],
        ("/v1/evaluation/matches:import", "post"): ["admin", "researcher"],
    }
    for (path, method), roles in evaluation_roles.items():
        operation = document["paths"][path][method]
        operation["x-required-roles"] = roles
        operation["x-contract-status"] = "implemented-provisional"
        operation["x-executable"] = True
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
