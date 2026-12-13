"""Deterministic OpenAPI and WG-3 consumer draft compatibility checks."""

from __future__ import annotations

import hashlib
import json
import re
from typing import get_args
from uuid import UUID

import pytest
from fastapi import APIRouter, Depends
from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator, ValidationError

from app.config import Settings
from app.domain.identity_contract import Principal, Role
from app.errors import GrainVisionError
from app.main import create_app
from app.routers.v1.users import get_admin_principal
from app.schemas.auth import AuthMeResponse
from app.schemas.users import (
    LinkUserRequest,
    UpdateUserRequest,
    UserCreatedResponse,
    UserPageResponse,
    UserResponse,
)
from app.security.dependencies import get_principal, require_roles
from scripts.export_openapi import OUTPUT, ROOT, build_document, render_document


def _json(relative_path: str) -> dict:
    return json.loads((ROOT / relative_path).read_text(encoding="utf-8"))


def _resolve_component_schema(document: dict, schema: dict) -> dict:
    reference = schema.get("$ref")
    if reference is None:
        return schema
    prefix = "#/components/schemas/"
    assert reference.startswith(prefix)
    return document["components"]["schemas"][reference.removeprefix(prefix)]


def _find_template_path(document: dict, actual_path: str, method: str) -> dict:
    for template, path_item in document["paths"].items():
        parts = [
            "[^/]+" if segment.startswith("{") and segment.endswith("}") else re.escape(segment)
            for segment in template.split("/")
        ]
        if re.fullmatch("/".join(parts), actual_path) and method.lower() in path_item:
            return path_item[method.lower()]
    raise AssertionError(f"No OpenAPI operation for {method} {actual_path}")


def test_pinned_openapi_matches_live_export_byte_for_byte() -> None:
    assert OUTPUT.read_bytes() == render_document(build_document())


def test_openapi_document_is_structurally_valid_and_has_complete_route_tiers() -> None:
    document = json.loads(OUTPUT.read_text(encoding="utf-8"))
    assert document["openapi"].startswith("3.1.")
    assert document["x-contract-scope"]["maturity"] == "proposed"
    assert document["x-wg3-route-catalog"]["gate0"] == "pending"
    assert document["paths"]["/v1/health"]["get"]["x-executable"] is True
    raw = create_app(Settings(database_url="sqlite:///:memory:")).openapi()
    for path, method in [
        ("/v1/auth/me", "get"),
        ("/v1/users", "get"),
        ("/v1/users", "post"),
        ("/v1/users/{user_id}", "get"),
        ("/v1/users/{user_id}", "patch"),
    ]:
        assert document["paths"][path][method].get("security") == raw["paths"][path][method].get(
            "security"
        )
        assert document["paths"][path][method].get("security")
    schemas = document["components"]["schemas"]
    assert "HTTPBearer" in document["components"]["securitySchemes"]
    assert {"DeviceID", "DeviceToken"} <= document["components"]["securitySchemes"].keys()
    for schema in schemas.values():
        if isinstance(schema, dict) and "properties" in schema:
            Draft202012Validator.check_schema(schema)

    operation_ids: set[str] = set()
    for path, path_item in document["paths"].items():
        path_names = set(re.findall(r"\{([^}]+)}", path))
        for method, operation in path_item.items():
            if method not in {"get", "post", "patch", "put", "delete"}:
                continue
            assert operation["operationId"] not in operation_ids
            operation_ids.add(operation["operationId"])
            declared = {
                param["name"]
                for param in operation.get("parameters", [])
                if param["in"] == "path" and param["required"]
            }
            assert path_names <= declared
            if operation.get("x-executable") is not True:
                assert {"401", "403", "503"} <= set(operation["responses"])
    assert not ({"409", "501"} & set(document["paths"]["/v1/auth/me"]["get"]["responses"]))

    for path, method in [
        ("/v1/auth/me", "get"),
        ("/v1/users", "get"),
        ("/v1/users", "post"),
        ("/v1/users/{user_id}", "get"),
        ("/v1/users/{user_id}", "patch"),
    ]:
        assert document["paths"][path][method]["x-contract-status"] == "approved-m1-identity"
        assert (
            document["paths"][path][method]["responses"]["422"]["content"]["application/json"][
                "schema"
            ]["$ref"]
            == "#/components/schemas/ErrorEnvelope"
        )
        for code, response in document["paths"][path][method]["responses"].items():
            if code.startswith("2"):
                continue
            assert response["content"]["application/json"]["schema"]["$ref"] == (
                "#/components/schemas/ErrorEnvelope"
            )
    for path, method in [
        ("/v1/users", "get"),
        ("/v1/users", "post"),
        ("/v1/users/{user_id}", "get"),
        ("/v1/users/{user_id}", "patch"),
    ]:
        assert set(document["paths"][path][method]["x-required-roles"]) == set(
            get_admin_principal.allowed_roles
        )
    assert set(document["paths"]["/v1/auth/me"]["get"]["x-required-roles"]) == set(get_args(Role))
    for route in document["x-wg3-route-catalog"]["canonical_routes"]:
        assert route["x-contract-status"] == "canonical-blueprint-draft"
        operation = document["paths"][route["path"]][route["method"].lower()]
        if operation["x-executable"] is True:
            assert operation["x-contract-status"] in {
                "approved-foundation",
                "implemented-provisional",
                "approved-m1-identity",
            }
            assert operation["x-executable"] is True
        else:
            assert operation["x-contract-status"] == "canonical-blueprint-draft"
            assert operation["x-executable"] is False
            assert operation["x-auth-before-gate"] is True
            assert operation["security"]
    pending = document["paths"]["/v1/pending-accounts"]["get"]
    proposed = document["x-wg3-route-catalog"]["proposed_unapproved"]
    pending_proposal = next(
        route
        for route in proposed["adr007_routes"]
        if route["path"] == "/v1/pending-accounts" and route["method"] == "GET"
    )
    assert pending_proposal["x-contract-status"] == "proposed-unapproved-adr007"
    if pending["x-executable"] is True:
        assert pending["x-contract-status"] == "implemented-provisional"
        assert pending["x-executable"] is True
    else:
        assert pending["x-contract-status"] == "proposed-unapproved-adr007"
    assert all(
        route["x-contract-status"] == "proposed-unapproved-od-b01"
        for route in proposed["od_b01_routes"]
    )
    assert all(
        route["x-contract-status"] == "proposed-unapproved-adr007"
        for route in proposed["adr007_routes"]
    )
    assert all(
        route["x-contract-status"] == "approved-m1-identity"
        for route in document["x-wg3-route-catalog"]["identity_routes"]["routes"]
    )
    assert document["x-proposed-unapproved"]["status"] == "proposed-unapproved"
    run_status = schemas["RunStatusDraft"]
    assert run_status["discriminator"]["propertyName"] == "job_status"
    assert schemas["RunFailed"]["x-proposed-fields"] == ["published_run_id", "fallback_used"]
    session_contract = next(
        route
        for route in document["x-wg3-route-catalog"]["canonical_routes"]
        if route["method"] == "POST" and route["path"] == "/v1/sessions"
    )
    assert session_contract["auth"] == "human_or_device"
    assert "device" in session_contract["roles"]
    assert "own device_id" in session_contract["device_scope"]
    assert document["paths"]["/v1/runs"]["get"]["x-contract-status"] == "implemented-provisional"
    run_list_fixture = _json("fixtures/wg3/run-list-v1.json")
    query_schema = schemas["RunListQueryDraft"]
    Draft202012Validator(query_schema, format_checker=Draft202012Validator.FORMAT_CHECKER).validate(
        run_list_fixture["query"]
    )
    assert "x-consumer-query-example" not in document["paths"]["/v1/runs"]["get"]


def test_identity_fixtures_round_trip_through_merged_pydantic_models() -> None:
    fixtures = _json("fixtures/wg3/identity-routes-v1.json")["fixtures"]
    models = {
        ("GET", "/v1/auth/me"): AuthMeResponse,
        ("GET", "/v1/users"): UserPageResponse,
        ("GET", "/v1/users/{user_id}"): UserResponse,
        ("POST", "/v1/users"): UserCreatedResponse,
        ("PATCH", "/v1/users/{user_id}"): UserResponse,
    }
    for fixture in fixtures:
        key = (fixture["method"], fixture["path"])
        model = models[key]
        if key == ("POST", "/v1/users"):
            LinkUserRequest.model_validate(fixture["request"])
        elif key == ("PATCH", "/v1/users/{user_id}"):
            UpdateUserRequest.model_validate(fixture["request"])
        model.model_validate(fixture["response"])


def test_canonical_route_and_run_fixtures_match_draft_schemas() -> None:
    document = json.loads(OUTPUT.read_text(encoding="utf-8"))
    fixtures = _json("fixtures/wg3/canonical-routes-v1.json")
    assert len(fixtures["routes"]) == 11
    run_schemas = document["components"]["schemas"]
    request_dtos = {
        "draft_create_session": "SessionCreateRequestDraft",
        "draft_upload_pair": "PairUploadRequestDraft",
        "draft_enqueue_run": "RunEnqueueRequestDraft",
        "draft_submit_evaluation": "EvaluationSubmissionRequestDraft",
        "draft_edge_sync": "EdgeSyncRequestDraft",
    }
    response_dtos = {
        "draft_create_session": "SessionCreateResponseDraft",
        "draft_upload_pair": "PairUploadResponseDraft",
        "draft_run_sweep": "SweepResponseDraft",
        "draft_get_blinded_task": "BlindedTaskResponseDraft",
        "draft_submit_evaluation": "EvaluationSubmissionResponseDraft",
        "draft_edge_sync": "EdgeSyncResponseDraft",
        "draft_export_run": "ExportJSONResponseDraft",
    }
    for route in fixtures["routes"]:
        path = route["path"].split("?")[0]
        operation = _find_template_path(document, path, route["method"])
        live_operation = operation["x-executable"] is True
        if live_operation:
            assert "x-consumer-request-example" not in operation
            assert "x-consumer-response-examples" not in operation
        else:
            assert operation["x-contract-status"] == "canonical-blueprint-draft"
            assert operation["x-consumer-request-example"] == route.get("request")
            expected_responses = route.get("responses", [route.get("response")])
            assert operation["x-consumer-response-examples"] == expected_responses
        draft_operation_id = operation["operationId"]
        if live_operation and route["method"] == "POST" and path == "/v1/sessions":
            draft_operation_id = "draft_create_session"
        if live_operation and route["method"] == "POST" and path == "/v1/edge/sync":
            draft_operation_id = "draft_edge_sync"
        request = route.get("request")
        if request is not None:
            dto = request_dtos.get(draft_operation_id)
            if dto:
                request_schema = run_schemas[dto]
            else:
                content = operation["requestBody"]["content"]
                request_schema = _resolve_component_schema(
                    document, next(iter(content.values()))["schema"]
                )
            Draft202012Validator(
                request_schema, format_checker=Draft202012Validator.FORMAT_CHECKER
            ).validate(request)
            if dto:
                assert request_schema == run_schemas[dto]
        for response in route.get("responses", [route.get("response", {})]):
            assert isinstance(response, dict)
            state = response.get("job_status", response.get("status"))
            if "job_status" in response and state in {"queued", "running", "succeeded", "failed"}:
                Draft202012Validator(
                    run_schemas[f"Run{state.title()}"],
                    format_checker=Draft202012Validator.FORMAT_CHECKER,
                ).validate(response)
            elif path == "/v1/runs" or (path.startswith("/v1/runs/") and path.count("/") == 3):
                assert response["status"] in {"queued", "running", "succeeded", "failed"}
                if route["method"] == "GET":
                    Draft202012Validator(
                        {**run_schemas["RunStatus"], "additionalProperties": False},
                        format_checker=Draft202012Validator.FORMAT_CHECKER,
                    ).validate(response)
            dto = response_dtos.get(draft_operation_id)
            if dto:
                Draft202012Validator(
                    run_schemas[dto], format_checker=Draft202012Validator.FORMAT_CHECKER
                ).validate(response)
        if path.endswith("/kernels"):
            assert route["response"] == {"items": [], "next_after": None}
    run_request = fixtures["routes"][2]["request"]
    assert UUID(run_request["image_pair_id"])
    for response in fixtures["routes"][2]["responses"]:
        assert response["status"] == "queued"


def test_errors_match_safe_envelope_schema_and_request_id_format() -> None:
    document = json.loads(OUTPUT.read_text(encoding="utf-8"))
    schema = document["components"]["schemas"]["DraftErrorEnvelope"]
    fixture = _json("fixtures/wg3/errors-v1.json")
    assert {item["status"] for item in fixture["error_envelopes"]} == {
        401,
        403,
        409,
        422,
        501,
        503,
    }
    for item in fixture["error_envelopes"]:
        Draft202012Validator(schema).validate(item["body"])
        assert re.fullmatch(r"req_[0-9a-f]{32}", item["body"]["request_id"])


def test_uuid_and_kernel_identifiers_are_disjoint() -> None:
    identifiers = _json("fixtures/wg3/identifiers-v1.json")
    assert str(UUID(identifiers["api_database_uuid"])) == identifiers["api_database_uuid"]
    assert re.fullmatch(r".+:k[0-9]+", identifiers["kernel_id"])
    with pytest.raises(ValueError):
        UUID(identifiers["kernel_id"])


def test_edge_sync_receipt_and_digest_match_approved_wire_contract() -> None:
    document = _json("openapi/v1.json")
    schema = document["components"]["schemas"]["EdgeSyncResponseDraft"]
    route = next(
        route
        for route in _json("fixtures/wg3/canonical-routes-v1.json")["routes"]
        if route["path"] == "/v1/edge/sync"
    )
    request, response = route["request"], route["response"]
    digest_body = {
        key: request[key] for key in ("event_type", "payload", "assets", "image_pair_id", "run_id")
    }
    digest_body["assets"] = sorted(
        digest_body["assets"], key=lambda asset: (asset["role"], asset["sha256"])
    )
    canonical = json.dumps(digest_body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    assert request["payload_sha256"] == hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    assert response["status"] == "committed"
    assert response["device_id"] == "6f1c2a9e-0000-4000-8000-000000000010"
    assert UUID(response["receipt_id"])
    for key in ("idempotency_key", "payload_sha256", "image_pair_id", "run_id"):
        assert response[key] == request[key]
    Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER).validate(
        response
    )
    replay = dict(response, status="acknowledged_replay")
    Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER).validate(
        replay
    )
    for invalid in (
        dict(response, status="acknowledged"),
        dict(response, durable_commit_verified=False),
    ):
        with pytest.raises(ValidationError):
            Draft202012Validator(schema).validate(invalid)
    for required in schema["required"]:
        with pytest.raises(ValidationError):
            Draft202012Validator(schema).validate(
                {key: value for key, value in response.items() if key != required}
            )


def test_48_field_golden_fixture_and_projection_isolation() -> None:
    schema = _json("fixtures/wg3/kernel-v1-schema-draft.json")
    golden = _json("fixtures/wg3/kernel-v1-golden-provisional.json")["record"]
    assert len(schema["properties"]) == 48
    assert set(golden) == set(schema["properties"])
    assert golden["kernel_id"] == f"{golden['run_id']}:k{golden['kernel_index']}"
    assert golden["registration_status"] == "converged"
    assert golden["residual_measurement_source"] == "calibration_target"
    assert golden["quantification_paradigm"] == "paradigm_2_modular_nir"
    assert golden["measurement_validity"] == "valid"
    assert golden["grain_class"] == "milled_grain"
    assert golden["exploratory_severity_band"] == "high"
    expected_enums = {
        "registration_status": ["converged", "failed", "not_required_rgb_only"],
        "residual_measurement_source": ["calibration_target", "embedded_landmarks", None],
        "quantification_paradigm": ["paradigm_1_end_to_end", "paradigm_2_modular_nir"],
        "measurement_validity": [
            "valid",
            "excluded_class",
            "invalid_registration",
            "invalid_missing_nir",
            "invalid_geometry",
            "invalid_ambiguous_association",
            "invalid_uncertain_roi",
        ],
        "grain_class": ["milled_grain", "discolored", "red", "paddy_admixture", "foreign_matter"],
        "exploratory_severity_band": ["trace_or_clear", "moderate", "high", "severe", None],
    }
    for name, enum_values in expected_enums.items():
        assert schema["properties"][name]["enum"] == enum_values
    Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER).validate(
        golden
    )
    invalid_uuid = dict(golden, run_id="not-a-uuid")
    with pytest.raises(ValidationError):
        Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER).validate(
            invalid_uuid
        )
    nullable_missing = dict(golden)
    del nullable_missing["r_chalk"]
    with pytest.raises(ValidationError):
        Draft202012Validator(schema).validate(nullable_missing)
    document = json.loads(OUTPUT.read_text(encoding="utf-8"))
    page_schema = document["components"]["schemas"]["RunKernelsPageDraft"]
    page_schema["properties"]["items"]["items"] = schema
    Draft202012Validator(page_schema, format_checker=Draft202012Validator.FORMAT_CHECKER).validate(
        {"items": [golden], "next_after": None}
    )
    projections = _json("fixtures/wg3/projections-v1.json")["schemas"]
    openapi_schemas = json.loads(OUTPUT.read_text(encoding="utf-8"))["components"]["schemas"]
    assert "CanonicalKernelRecordV1Draft" not in projections
    assert set(projections["KernelSummaryProjection"]) != set(golden)
    summary = projections["KernelSummaryProjection"]
    summary_schema = openapi_schemas["KernelSummaryProjection"]
    assert set(summary) == set(summary_schema["required"])
    assert summary == {key: golden[key] for key in summary_schema["required"]}
    Draft202012Validator(
        summary_schema, format_checker=Draft202012Validator.FORMAT_CHECKER
    ).validate(summary)
    summary_page_schema = openapi_schemas["RunKernelSummariesPageDraft"]
    assert summary_page_schema["required"] == ["items", "next_after"]
    assert summary_page_schema["properties"]["items"]["items"] == {
        "$ref": "#/components/schemas/KernelSummaryProjection"
    }
    response_schema = document["paths"]["/v1/runs/{run_id}/kernels"]["get"]["responses"]["200"][
        "content"
    ]["application/json"]["schema"]
    assert {branch["$ref"] for branch in response_schema["anyOf"]} == {
        "#/components/schemas/RunKernelsPageDraft",
        "#/components/schemas/RunKernelSummariesPageDraft",
    }
    summary_page_schema["properties"]["items"]["items"] = summary_schema
    Draft202012Validator(summary_page_schema).validate({"items": [summary], "next_after": "1"})
    with pytest.raises(ValidationError):
        Draft202012Validator(summary_page_schema).validate({"items": [summary]})
    assert set(projections["DashboardRunProjectionS1"]) != set(golden)
    Draft202012Validator(openapi_schemas["DashboardRunProjectionS1"]).validate(
        projections["DashboardRunProjectionS1"]
    )
    with pytest.raises(ValidationError):
        Draft202012Validator(schema).validate(projections["KernelSummaryProjection"])


def test_digest_vectors_use_canonical_json_and_sha256() -> None:
    vector_file = _json("fixtures/wg3/digest-vectors-v1.json")
    numeric_vector = next(
        vector for vector in vector_file["vectors"] if vector["name"].startswith("numeric-")
    )
    assert numeric_vector["value"]["payload"]["cultivar"] == "NSIC Rc 222 — Malagkit (Pula)"
    assert all(
        isinstance(value, int) and not isinstance(value, bool)
        for value in numeric_vector["value"]["payload"]["measurements"].values()
    )
    for vector in vector_file["vectors"]:
        value = dict(vector["value"])
        value["assets"] = sorted(
            value["assets"], key=lambda asset: (asset["role"], asset["sha256"])
        )
        canonical = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        assert canonical == vector["canonical_json"]
        assert hashlib.sha256(canonical.encode("utf-8")).hexdigest() == vector["sha256"]


def test_authentication_and_role_gate_run_before_test_only_501() -> None:
    app = create_app(Settings(database_url="sqlite:///:memory:"))
    router = APIRouter()
    gate_reached = False

    @router.get("/test-only-gated-route", dependencies=[Depends(require_roles("admin"))])
    def gated_route() -> None:
        nonlocal gate_reached
        gate_reached = True
        raise GrainVisionError(
            "Not available until gate.", error_code="not_available_until_gate", status_code=501
        )

    app.include_router(router, prefix="/v1")
    with TestClient(app) as client:
        unauthenticated = client.get("/v1/test-only-gated-route")
        assert unauthenticated.status_code == 401
        assert gate_reached is False

        app.dependency_overrides[get_principal] = lambda: Principal(
            UUID("7d9f1b3e-4c6a-4e8b-a0c2-3e5a7c9e1b4d"), "operator", "Synthetic Operator"
        )
        forbidden = client.get("/v1/test-only-gated-route")
        assert forbidden.status_code == 403
        assert gate_reached is False
    app.dependency_overrides.clear()


def test_session_navigation_operations_declare_error_envelopes() -> None:
    document = build_document()
    for path in ("/v1/sessions", "/v1/sessions/{session_id}/pairs"):
        responses = document["paths"][path]["get"]["responses"]
        for status in ("401", "403", "404", "422", "503"):
            assert responses[status]["content"]["application/json"]["schema"] == {
                "$ref": "#/components/schemas/ErrorEnvelope"
            }, (path, status)
