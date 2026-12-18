"""Synthetic provisional benchmark acceptance cases."""

import hashlib
import io
import json
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event, func, select, text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session

from app.config import Settings
from app.db.engine import create_db_engine
from app.db.session import create_session_factory
from app.domain.identity_contract import Principal
from app.main import create_app
from app.models.benchmarks import DatasetVersion, EvaluationMetric, EvaluationReport
from app.security.dependencies import get_principal
from app.services.benchmarks import list_benchmarks
from app.services.report_ingest import ReportConflict, ingest_report
from tests.capture_support import seed_asset, seed_users

HASH = "a" * 64


class VerifiedBlobs:
    def open_verified(self, sha256):
        assert len(sha256) == 64
        return io.BytesIO(b"verified")


def metric(**changes):
    row = dict(
        model_family="synthetic",
        model_arm="A_rgb",
        split="test",
        stratum="all",
        evaluation_unit="sample",
        population="all_samples",
        n_denominator=3,
        metric_name="accuracy",
        value=0.5,
    )
    row.update(changes)
    return row


def payload(**changes):
    report = dict(
        dataset_version_tag="synthetic-v1",
        manifest_sha256=HASH,
        split_strategy="sample_grouped",
        gate="3A",
        experiment_label="synthetic",
        report_version="v1",
        producer_git_sha="b" * 40,
        ai_core_version="synthetic",
        reference_snapshot_sha256=HASH,
        metrics=[metric()],
    )
    report.update(changes)
    return report


def save_report(tmp_path, report):
    raw = json.dumps(report, sort_keys=True).encode()
    path = tmp_path / (hashlib.sha256(raw).hexdigest() + ".json")
    path.write_bytes(raw)
    return path, hashlib.sha256(raw).hexdigest()


def test_ingest_replay_versions_and_atomicity(migrated_db_url, tmp_path):
    engine = create_db_engine(migrated_db_url)
    users = seed_users(engine)
    seed_asset(engine, HASH)
    factory = create_session_factory(engine)
    blobs = VerifiedBlobs()

    registered = set()

    def ingest(report):
        path, digest = save_report(tmp_path, report)
        if digest not in registered:
            seed_asset(engine, digest)
            registered.add(digest)
        return ingest_report(path, digest, users["researcher"], factory, blobs)

    first = ingest(payload())
    assert ingest(payload()) == first
    with factory() as session:
        assert session.scalar(select(func.count()).select_from(EvaluationReport)) == 1
        assert list_benchmarks(session).items[0].reference_snapshot_sha256 == HASH
        assert list_benchmarks(session, "3B").items == []
    with pytest.raises(ReportConflict):
        ingest(payload(producer_git_sha="c" * 40))
    with pytest.raises(ReportConflict, match="Dataset version"):
        ingest(payload(experiment_label="other", split_strategy="different"))
    second = ingest(payload(report_version="v2"))
    assert second != first
    third = ingest(payload(dataset_version_tag="synthetic-gate-3b", gate="3B"))
    assert third != second
    with factory() as session:
        assert len(list_benchmarks(session, "3A").items) == 2
        assert len(list_benchmarks(session, "3B").items) == 1
    with pytest.raises((ValueError, IntegrityError)):
        ingest(payload(report_version="v3", metrics=[metric(), metric()]))
    with factory() as session:
        assert session.scalar(select(func.count()).select_from(EvaluationReport)) == 3
        assert session.scalar(select(func.count()).select_from(DatasetVersion)) == 2
    engine.dispose()


def test_metric_identity_and_immutability(migrated_db_url, tmp_path):
    engine = create_db_engine(migrated_db_url)
    users = seed_users(engine)
    seed_asset(engine, HASH)
    factory = create_session_factory(engine)
    variants = [
        metric(population="all_samples"),
        metric(population="matched_kernels"),
        metric(stratum="cultivar"),
        metric(evaluation_unit="kernel"),
        metric(n_denominator=4),
    ]
    path, digest = save_report(tmp_path, payload(metrics=variants))
    seed_asset(engine, digest)
    report_id = ingest_report(path, digest, users["admin"], factory, VerifiedBlobs())
    with factory() as session:
        assert len(list_benchmarks(session).items) == 5
    for statement in (
        EvaluationReport.__table__.update().values(gate="3B"),
        EvaluationReport.__table__.delete(),
        EvaluationMetric.__table__.update().values(value=0.1),
        EvaluationMetric.__table__.delete(),
    ):
        with pytest.raises(DBAPIError), engine.begin() as conn:
            conn.execute(statement)
    from uuid import uuid4

    for label, overrides in (
        ("null_artifact", {"quantification_paradigm": "p1", "seed": 1}),
        ("null_paradigm", {"seed": 1}),
        ("null_seed", {"quantification_paradigm": "p1"}),
    ):
        values = metric(stratum=label, **overrides)
        with engine.begin() as conn:
            conn.execute(
                EvaluationMetric.__table__.insert().values(
                    id=uuid4(), report_id=report_id, **values
                )
            )
        with pytest.raises(DBAPIError), engine.begin() as conn:
            conn.execute(
                EvaluationMetric.__table__.insert().values(
                    id=uuid4(), report_id=report_id, **values
                )
            )
    with pytest.raises(DBAPIError), engine.begin() as conn:
        conn.execute(
            EvaluationMetric.__table__.insert().values(
                id=uuid4(), report_id=report_id, **metric(stratum="sentinel", seed=-2147483648)
            )
        )
    engine.dispose()


def test_provenance_hash_and_strict_contract(migrated_db_url, tmp_path):
    engine = create_db_engine(migrated_db_url)
    users = seed_users(engine)
    seed_asset(engine, HASH)
    factory = create_session_factory(engine)
    path, digest = save_report(tmp_path, payload())
    with pytest.raises(ValueError, match="SHA-256"):
        ingest_report(path, "c" * 64, users["admin"], factory, VerifiedBlobs())
    with factory() as session:
        assert session.scalar(select(func.count()).select_from(EvaluationReport)) == 0
    engine.dispose()


def test_read_role_gate_before_db_or_feature_error():
    app = create_app(Settings(database_url="sqlite:///:memory:"))
    with TestClient(app) as client:
        assert client.get("/v1/benchmarks").status_code == 401
        for role in ("evaluator", "operator"):
            app.dependency_overrides[get_principal] = lambda role=role: Principal(
                UUID(int=1), role, "Synthetic"
            )
            assert client.get("/v1/benchmarks").status_code == 403
    app.dependency_overrides.clear()


def test_concurrent_import_replays_after_unique_race(migrated_db_url, tmp_path, monkeypatch):
    if not migrated_db_url.startswith("postgresql"):
        pytest.skip("PostgreSQL concurrent insert semantics")
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    import app.services.report_ingest as ingest_module

    engine = create_db_engine(migrated_db_url)
    users = seed_users(engine)
    seed_asset(engine, HASH)
    path, digest = save_report(tmp_path, payload())
    seed_asset(engine, digest)
    factory = create_session_factory(engine)
    seed_path, seed_digest = save_report(tmp_path, payload(experiment_label="dataset-seed"))
    seed_asset(engine, seed_digest)
    ingest_report(seed_path, seed_digest, users["researcher"], factory, VerifiedBlobs())
    barrier = Barrier(2)
    original = ingest_module.report_by_identity

    def synchronize(*args):
        result = original(*args)
        barrier.wait(timeout=10)
        return result

    monkeypatch.setattr(ingest_module, "report_by_identity", synchronize)
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [
                pool.submit(
                    ingest_report, path, digest, users["researcher"], factory, VerifiedBlobs()
                )
                for _ in range(2)
            ]
            assert futures[0].result(timeout=20) == futures[1].result(timeout=20)
    finally:
        engine.dispose()


def test_invalid_report_contract_and_assets(migrated_db_url, tmp_path):
    from pydantic import ValidationError

    from app.schemas.benchmarks import ReportIn

    for report in (
        payload(report_version="bad version"),
        payload(metrics=[metric(quantification_paradigm="")]),
        payload(metrics=[metric(n_denominator=3_000_000_000)]),
    ):
        with pytest.raises(ValidationError):
            ReportIn.model_validate(report)
    engine = create_db_engine(migrated_db_url)
    users = seed_users(engine)
    seed_asset(engine, HASH)
    factory = create_session_factory(engine)
    path, digest = save_report(tmp_path, payload())
    with pytest.raises(ValueError, match="unregistered asset"):
        ingest_report(path, digest, users["admin"], factory, VerifiedBlobs())
    seed_asset(engine, digest)

    class CorruptBlobs:
        def open_verified(self, sha256):
            raise ValueError("corrupt blob")

    with pytest.raises(ValueError, match="corrupt blob"):
        ingest_report(path, digest, users["admin"], factory, CorruptBlobs())
    engine.dispose()


def test_benchmark_read_roles(migrated_db_url):
    engine = create_db_engine(migrated_db_url)
    users = seed_users(engine)
    app = create_app(
        Settings(database_url=migrated_db_url, sole_admin_auth_user_id=users["admin"])
    )
    with TestClient(app) as client:
        for role in ("admin", "researcher"):
            app.dependency_overrides[get_principal] = lambda role=role: Principal(
                users[role],
                role,
                "Synthetic",
                auth_user_id=users[role] if role == "admin" else None,
            )
            assert client.get("/v1/benchmarks").status_code == 200
        app.dependency_overrides.clear()
        assert client.get(
            "/v1/benchmarks", headers={"X-Device-Id": str(UUID(int=1)), "X-Device-Token": "x" * 32}
        ).status_code in (401, 403)
    engine.dispose()


def test_report_version_db_check_and_postgres_privileges(migrated_db_url, tmp_path):
    engine = create_db_engine(migrated_db_url)
    users = seed_users(engine)
    seed_asset(engine, HASH)
    path, digest = save_report(tmp_path, payload())
    seed_asset(engine, digest)
    report_id = ingest_report(
        path, digest, users["admin"], create_session_factory(engine), VerifiedBlobs()
    )
    from uuid import uuid4

    with engine.connect() as conn:
        row = dict(
            conn.execute(
                EvaluationReport.__table__.select().where(EvaluationReport.id == report_id)
            )
            .mappings()
            .one()
        )
    for bad in ("", "bad version", "x" * 65):
        with pytest.raises(DBAPIError), engine.begin() as conn:
            conn.execute(
                EvaluationReport.__table__.insert().values(
                    {**row, "id": uuid4(), "report_version": bad, "experiment_label": "db-check"}
                )
            )
    if engine.dialect.name == "postgresql":
        for table in ("dataset_versions", "evaluation_reports", "evaluation_metrics"):
            with pytest.raises(DBAPIError), engine.begin() as conn:
                conn.exec_driver_sql(f"TRUNCATE gv.{table} CASCADE")
            with engine.connect() as conn:
                for privilege in ("UPDATE", "DELETE", "TRUNCATE"):
                    assert not conn.execute(
                        text("SELECT has_table_privilege('gv_runtime', :t, :p)"),
                        {"t": f"gv.{table}", "p": privilege},
                    ).scalar_one()
    engine.dispose()


@pytest.mark.parametrize("second_change", ["distinct", "conflict"])
def test_concurrent_new_dataset_version_retry(
    migrated_db_url, tmp_path, monkeypatch, second_change
):
    if not migrated_db_url.startswith("postgresql"):
        pytest.skip("PostgreSQL concurrent insert semantics")
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier, Lock

    import app.services.report_ingest as ingest_module

    engine = create_db_engine(migrated_db_url)
    users = seed_users(engine)
    seed_asset(engine, HASH)
    second = (
        {"experiment_label": "other"}
        if second_change == "distinct"
        else {"producer_git_sha": "c" * 40}
    )
    reports = [
        payload(dataset_version_tag="race-v1"),
        payload(dataset_version_tag="race-v1", **second),
    ]
    saved = [save_report(tmp_path, report) for report in reports]
    for _, digest in saved:
        seed_asset(engine, digest)
    factory = create_session_factory(engine)
    barrier, lock, calls = Barrier(2), Lock(), []
    original = ingest_module.report_by_identity

    def count(*args):
        with lock:
            calls.append(1)
        return original(*args)

    def sync_new_dataset(session, _context, _instances):
        if any(isinstance(obj, DatasetVersion) for obj in session.new):
            barrier.wait(timeout=10)  # both writers saw no dataset; only first attempts add one

    monkeypatch.setattr(ingest_module, "report_by_identity", count)
    event.listen(Session, "before_flush", sync_new_dataset)

    def run(item):
        try:
            return ingest_report(item[0], item[1], users["researcher"], factory, VerifiedBlobs())
        except ReportConflict as exc:
            return exc

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(run, saved))
        # winner checks once; loser checks after the IntegrityError, then once more on retry
        assert len(calls) == (3 if second_change == "distinct" else 2)
        with factory() as session:
            datasets = session.scalar(select(func.count()).select_from(DatasetVersion))
            report_count = session.scalar(select(func.count()).select_from(EvaluationReport))
            metric_count = session.scalar(select(func.count()).select_from(EvaluationMetric))
        assert datasets == 1
        if second_change == "distinct":
            assert all(isinstance(r, UUID) for r in results) and results[0] != results[1]
            assert (report_count, metric_count) == (2, 2)
        else:
            assert sum(isinstance(r, ReportConflict) for r in results) == 1
            assert (report_count, metric_count) == (1, 1)
    finally:
        event.remove(Session, "before_flush", sync_new_dataset)
        engine.dispose()


def test_retry_is_bounded_and_unexplained_errors_stay_raw(migrated_db_url, tmp_path, monkeypatch):
    import app.services.report_ingest as ingest_module

    engine = create_db_engine(migrated_db_url)
    users = seed_users(engine)
    seed_asset(engine, HASH)
    factory = create_session_factory(engine)
    reports = {}
    for name, changes in (
        ("first", {}),
        ("other", {"experiment_label": "other"}),
        ("fresh", {"dataset_version_tag": "never-created"}),
    ):
        path, digest = save_report(tmp_path, payload(**changes))
        seed_asset(engine, digest)
        reports[name] = (path, digest)
    first_id = ingest_report(*reports["first"], users["admin"], factory, VerifiedBlobs())
    attempts = []

    def always_lose(*args):
        attempts.append(1)
        raise IntegrityError("INSERT", {}, Exception("synthetic unique violation"))

    monkeypatch.setattr(ingest_module, "_insert_report", always_lose)
    # A winner holding the same bytes is a replay, never an error.
    assert ingest_report(*reports["first"], users["admin"], factory, VerifiedBlobs()) == first_id
    attempts.clear()
    with pytest.raises(IntegrityError):  # dataset exists: exactly one retry, then the raw error
        ingest_report(*reports["other"], users["admin"], factory, VerifiedBlobs())
    assert len(attempts) == 2
    attempts.clear()
    with pytest.raises(IntegrityError):  # no dataset: not a race we can explain, no retry
        ingest_report(*reports["fresh"], users["admin"], factory, VerifiedBlobs())
    assert len(attempts) == 1
    engine.dispose()
