"""Tests for GET /v1/health on SQLite, PostgreSQL, unreachable DB, and unready blob store."""

from __future__ import annotations

import os
from pathlib import Path

from fastapi.testclient import TestClient

from app import __version__
from app.config import Settings
from app.main import create_app


def test_health_ok_when_database_reachable_and_migrated(migrated_db_url: str) -> None:
    settings = Settings(
        _env_file=None,
        env="test",
        database_url=migrated_db_url,
    )
    app = create_app(settings)
    with TestClient(app) as client:
        resp = client.get("/v1/health")

    assert resp.status_code == 200
    body = resp.json()
    assert body == {
        "status": "ok",
        "app_version": __version__,
        "database_reachable": True,
        "alembic_current_revision": "0002_capture",
        "alembic_head_revision": "0002_capture",
        "alembic_up_to_date": True,
        "blob_store_ready": True,
    }
    raw_text = resp.text
    assert "gv_dev_local_only" not in raw_text
    assert "/home/" not in raw_text
    assert str(settings.blob_root) not in raw_text
    assert "sqlite" not in raw_text
    assert "postgresql" not in raw_text
    assert [p for p in settings.blob_root.rglob("*") if not p.is_dir()] == []
    assert "security" not in app.openapi()["paths"]["/v1/health"]["get"]


def test_health_degraded_200_when_database_reachable_but_unmigrated_and_store_ready(
    db_url: str,
) -> None:
    settings = Settings(
        _env_file=None,
        env="test",
        database_url=db_url,
    )
    app = create_app(settings)
    with TestClient(app) as client:
        resp = client.get("/v1/health")

    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "degraded"
    assert body["database_reachable"] is True
    assert body["alembic_up_to_date"] is False
    assert body["blob_store_ready"] is True
    assert str(settings.blob_root) not in resp.text


def test_health_degraded_503_when_database_unreachable() -> None:
    settings = Settings(
        _env_file=None,
        env="test",
        database_url="postgresql+psycopg://gv_dev:local_only_pw@127.0.0.1:59999/unreachable_db",
    )
    app = create_app(settings)
    with TestClient(app) as client:
        resp = client.get("/v1/health")

    assert resp.status_code == 503
    body = resp.json()
    assert body["status"] == "degraded"
    assert body["app_version"] == __version__
    assert body["database_reachable"] is False
    assert body["alembic_current_revision"] is None
    assert body["alembic_head_revision"] == "0002_capture"
    assert body["alembic_up_to_date"] is False
    assert body["blob_store_ready"] is True
    assert "local_only_pw" not in resp.text
    assert "59999" not in resp.text
    assert str(settings.blob_root) not in resp.text


def test_health_degraded_503_when_blob_store_unready(
    migrated_db_url: str,
    tmp_path: Path,
) -> None:
    missing_root = tmp_path / "missing-blob-root"
    missing_settings = Settings(
        _env_file=None,
        env="test",
        database_url=migrated_db_url,
        blob_root=missing_root,
    )
    with TestClient(create_app(missing_settings)) as client:
        resp = client.get("/v1/health")

    assert resp.status_code == 503
    body = resp.json()
    assert body["status"] == "degraded"
    assert body["database_reachable"] is True
    assert body["alembic_up_to_date"] is True
    assert body["blob_store_ready"] is False
    assert str(missing_root) not in resp.text
    assert str(tmp_path) not in resp.text

    if os.geteuid() != 0:
        unwritable_root = tmp_path / "unwritable-blob-root"
        unwritable_root.mkdir()
        os.chmod(unwritable_root, 0o555)
        try:
            unwritable_settings = Settings(
                _env_file=None,
                env="test",
                database_url=migrated_db_url,
                blob_root=unwritable_root,
            )
            with TestClient(create_app(unwritable_settings)) as client:
                unwritable_resp = client.get("/v1/health")
        finally:
            os.chmod(unwritable_root, 0o755)

        assert unwritable_resp.status_code == 503
        unwritable_body = unwritable_resp.json()
        assert unwritable_body["status"] == "degraded"
        assert unwritable_body["blob_store_ready"] is False
        assert str(unwritable_root) not in unwritable_resp.text
        assert str(tmp_path) not in unwritable_resp.text
