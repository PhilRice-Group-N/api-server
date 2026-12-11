"""Replay proposed capture examples against the live API on both database engines."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from pathlib import Path
from uuid import UUID

import pytest

from app.schemas.capture import (
    CultivarPageResponse,
    CultivarResponse,
    ImagePairResponse,
    SamplePageResponse,
    SampleResponse,
    SessionResponse,
)
from tests.test_pair_routes import make_image_bytes
from tests.test_pair_routes import pair_route_context as pair_route_context

pytest_plugins = ("tests.capture_support",)

ROOT = Path(__file__).parent / "contracts" / "capture-v1"
CASES = (
    "cultivar-201",
    "cultivar-page-200",
    "sample-pilot-201",
    "sample-research-201",
    "sample-replay-200",
    "sample-page-200",
    "session-replay-201",
    "session-pi5-201",
    "session-device-required-422",
    "pair-replay-201",
    "pair-pi5-201",
    "pair-idempotent-200",
    "pair-immutable-409",
    "pair-dimension-422",
    "pair-missing-manifest-422",
    "image-pair-200-fixture-qc",
    "pair-missing-token-401",
    "pair-wrong-role-403",
    "pair-other-principal-403",
)
_UUID = "00000000-0000-4000-8000-000000000001"
_TIMESTAMP_FIELDS = {"created_at", "started_at", "captured_at", "archived_at"}
_DYNAMIC_FIELDS = {"request_id", "next_after"}


def _compare(expected: object, actual: object, key: str = "") -> None:
    if key in _DYNAMIC_FIELDS:
        return
    if key.endswith("_id") or key in _TIMESTAMP_FIELDS:
        if key.endswith("_id") and actual is not None:
            UUID(str(actual))
        if key in _TIMESTAMP_FIELDS and actual is not None:
            assert datetime.fromisoformat(str(actual).replace("Z", "+00:00")).tzinfo is not None
        return
    if isinstance(expected, dict):
        assert isinstance(actual, dict) and set(actual) == set(expected)
        for child, value in expected.items():
            _compare(value, actual[child], child)
    elif isinstance(expected, list):
        assert isinstance(actual, list) and len(actual) == len(expected)
        for left, right in zip(expected, actual, strict=True):
            _compare(left, right)
    elif key == "message":
        assert isinstance(actual, str) and actual
    elif (
        key == "sample_code"
        and isinstance(expected, str)
        and re.fullmatch(r"BAG-[0-9a-f]{12}", expected)
    ):
        assert isinstance(actual, str) and re.fullmatch(r"BAG-[0-9a-f]{12}", actual)
    else:
        assert actual == expected, key


def _exercise(context: dict, name: str):
    client = context["client"]
    headers = {"Authorization": "Bearer admin"}
    sample_id = context["sample"]
    op_session = context["op_session"]
    replay_session = context["replay_session"]
    cultivar = {
        "nsic_code": "NSIC Rc 777",
        "common_name": "Synthetic cultivar",
        "grain_type": "long",
    }
    sample = {"sample_id": _UUID, "sample_code": "BAG-CONFORMANCE", "is_pilot": True}
    session = {
        "session_id": _UUID,
        "sample_id": str(sample_id),
        "capture_source": "dataset_replay",
        "started_at": "2026-12-08T09:30:00Z",
    }
    if name.startswith("cultivar"):
        if name.endswith("201"):
            return {"method": "POST", "path": "/v1/cultivars", "body": cultivar}, client.post(
                "/v1/cultivars", headers=headers, json=cultivar
            )
        return {"method": "GET", "path": "/v1/cultivars", "body": None}, client.get(
            "/v1/cultivars", headers=headers
        )
    if name.startswith("sample"):
        if name == "sample-research-201" or name == "sample-page-200":
            created = client.post("/v1/cultivars", headers=headers, json=cultivar)
            assert created.status_code == 201
            sample.update(cultivar_id=created.json()["cultivar_id"], is_pilot=False)
        if name == "sample-page-200":
            client.post("/v1/samples", headers=headers, json=sample)
            return {"method": "GET", "path": "/v1/samples", "body": None}, client.get(
                "/v1/samples", headers=headers
            )
        if name == "sample-replay-200":
            first = client.post("/v1/samples", headers=headers, json=sample)
            assert first.status_code == 201
        return {"method": "POST", "path": "/v1/samples", "body": sample}, client.post(
            "/v1/samples", headers=headers, json=sample
        )
    if name.startswith("session"):
        if name == "session-pi5-201":
            session.update(capture_source="pi5_conveyor_v2", device_id=str(context["device"]))
        if name == "session-device-required-422":
            session["capture_source"] = "pi5_conveyor_v2"
        return {"method": "POST", "path": "/v1/sessions", "body": session}, client.post(
            "/v1/sessions", headers=headers, json=session
        )

    rgb = make_image_bytes(size=(20, 20))
    nir = make_image_bytes(mode="L", size=(20, 20), color=50)
    manifest = b'{"manifest_version":1,"pairs":1}\n'
    is_replay = name in {"pair-replay-201", "pair-missing-manifest-422"}
    target = replay_session if is_replay else op_session
    path = f"/v1/sessions/{target}/pairs"
    metadata = {
        "frame_index": 0,
        "pairing_method": "archival_timestamp_match" if is_replay else "sequential_capture",
    }
    files = {"rgb": ("rgb.png", rgb, "image/png"), "nir": ("nir.png", nir, "image/png")}
    if is_replay:
        metadata["source_manifest_sha256"] = hashlib.sha256(manifest).hexdigest()
        if name != "pair-missing-manifest-422":
            files["manifest"] = ("manifest.json", manifest, "application/json")
    if name == "pair-dimension-422":
        files["nir"] = ("nir.png", make_image_bytes(mode="L", size=(20, 18), color=50), "image/png")
    if name in {"pair-idempotent-200", "pair-immutable-409", "image-pair-200-fixture-qc"}:
        first = client.post(
            path,
            headers={"Authorization": "Bearer operator"},
            files=files,
            data={"metadata": json.dumps(metadata)},
        )
        assert first.status_code == 201, first.text
        if name == "image-pair-200-fixture-qc":
            get_path = f"/v1/image-pairs/{first.json()['image_pair_id']}"
            return {
                "method": "GET",
                "path": "/v1/image-pairs/{image_pair_id}",
                "body": None,
            }, client.get(get_path, headers={"Authorization": "Bearer operator"})
        if name == "pair-immutable-409":
            files["rgb"] = (
                "rgb.png",
                make_image_bytes(size=(20, 20), color=(10, 20, 30)),
                "image/png",
            )
    role = "admin" if is_replay else "operator"
    if name == "pair-missing-token-401":
        role = ""
        files = {}
    elif name == "pair-wrong-role-403":
        role = "evaluator"
        files = {}
    elif name == "pair-other-principal-403":
        # Valid multipart from another operator: passes the role gate and body
        # validation, so only the session ownership check can deny it.
        role = "other_operator"
    request = {
        "method": "POST",
        "path": "/v1/sessions/{session_id}/pairs",
        "role": role or "unauthenticated",
        "body": metadata,
        "files": list(files),
    }
    auth = {"Authorization": f"Bearer {role}"} if role else {}
    return request, client.post(
        path, headers=auth, files=files, data={"metadata": json.dumps(metadata)}
    )


@pytest.mark.parametrize("name", CASES)
def test_capture_fixture_replay(pair_route_context, name: str) -> None:
    path = ROOT / "fixtures" / f"{name}.json"
    request, actual = _exercise(pair_route_context, name)
    fixture = json.loads(path.read_text())
    assert fixture["fixture_id"] == name
    assert fixture["request"]["method"] == request["method"]
    assert fixture["request"]["path"] == request["path"]
    assert actual.status_code == fixture["response"]["status"], actual.text
    body = actual.json()
    expected = fixture["response"]["body"]
    if actual.status_code < 400:
        model = (
            CultivarPageResponse
            if name == "cultivar-page-200"
            else CultivarResponse
            if name == "cultivar-201"
            else SamplePageResponse
            if name == "sample-page-200"
            else SampleResponse
            if name.startswith("sample")
            else SessionResponse
            if name.startswith("session")
            else ImagePairResponse
        )
        model.model_validate(expected)
        model.model_validate(body)
    else:
        assert set(body) == {"error", "message", "request_id", "details"}
        assert body["request_id"].startswith("req_")
    _compare(expected, body)
    if name == "pair-other-principal-403":
        assert body["error"] == "forbidden"
        assert request["files"] == ["rgb", "nir"]
        # Ownership denial wrote nothing: the owner's identical upload is new (201).
        owner = pair_route_context["client"].post(
            f"/v1/sessions/{pair_route_context['op_session']}/pairs",
            headers={"Authorization": "Bearer operator"},
            files={
                "rgb": ("rgb.png", make_image_bytes(size=(20, 20)), "image/png"),
                "nir": (
                    "nir.png",
                    make_image_bytes(mode="L", size=(20, 20), color=50),
                    "image/png",
                ),
            },
            data={"metadata": json.dumps(request["body"])},
        )
        assert owner.status_code == 201, owner.text
    if name.startswith("pair") or name.startswith("image-pair"):
        if actual.status_code < 400:
            assert body["qc_report"]["qc_engine"] == "fixture"
            assert body["qc_report"]["genuine"] is False
            assert body["qc_status"] != "passed"


def test_capture_manifest() -> None:
    manifest = json.loads((ROOT / "manifest.json").read_text())
    assert manifest["contract_version"] == "capture-v1/0.1.0-proposed"
    assert manifest["status"] == "PROPOSED"
    paths = {entry["path"] for entry in manifest["files"]}
    assert paths == {
        str(p.relative_to(ROOT))
        for p in ROOT.rglob("*")
        if p.is_file() and p.name not in {"manifest.json", "SOURCE_COMMIT", "CONFORMANCE.md"}
    }
    for entry in manifest["files"]:
        assert hashlib.sha256((ROOT / entry["path"]).read_bytes()).hexdigest() == entry["sha256"]
