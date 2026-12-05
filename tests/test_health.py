"""Tests for GET /v1/health on SQLite, PostgreSQL, and unreachable DB."""

from __future__ import annotations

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
        "alembic_current_revision": "0001_identity",
        "alembic_head_revision": "0001_identity",
        "alembic_up_to_date": True,
    }
    raw_text = resp.text
    assert "gv_dev_local_only" not in raw_text
    assert "/home/" not in raw_text
    assert "sqlite" not in raw_text
    assert "postgresql" not in raw_text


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
    assert body["alembic_head_revision"] == "0001_identity"
    assert body["alembic_up_to_date"] is False
    assert "local_only_pw" not in resp.text
    assert "59999" not in resp.text
