"""Durable queue acceptance tests over SQLite and local PostgreSQL."""

from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from uuid import uuid4

import pytest
from sqlalchemy import event, select
from sqlalchemy.exc import DBAPIError

from app.config import Settings
from app.db.engine import create_db_engine
from app.models.analysis import JobAttempt, JobQueue, ModelArtifact
from app.models.capture import Asset
from app.models.identity import User
from app.services.job_queue import IdempotencyKeyReuse, JobQueueService, JobRequestError
from tests.capture_support import (
    NOW,
    seed_asset,
    seed_cultivar,
    seed_pair,
    seed_sample,
    seed_session,
    seed_users,
)


@pytest.fixture
def queue_env(migrated_db_url):
    engine = create_db_engine(migrated_db_url)
    users = seed_users(engine)
    cultivar = seed_cultivar(engine)
    sample = seed_sample(engine, users["admin"], cultivar_id=cultivar)
    capture = seed_session(engine, sample, user_id=users["admin"])
    sha = seed_asset(engine)
    pair_id = seed_pair(engine, capture, user_id=users["admin"])
    artifact_id = uuid4()
    with engine.begin() as conn:
        conn.execute(
            ModelArtifact.__table__.insert().values(
                id=artifact_id,
                family="yolo11n-seg",
                arm_code="A_rgb",
                version_tag="v1",
                runtime_format="onnx",
                precision="fp32",
                sha256=sha,
                artifact_manifest_sha256=sha,
                artifact_identity_sha256="d" * 64,
                input_channels=3,
                input_size=640,
                class_map_json={},
                registered_by_user_id=users["admin"],
                created_at=NOW,
            )
        )
    yield (
        engine,
        JobQueueService(engine),
        SimpleNamespace(user_id=users["admin"], device_id=None),
        pair_id,
        artifact_id,
    )
    engine.dispose()


def enqueue(env, key="one", **changes):
    _engine, service, principal, pair_id, artifact_id = env
    args = dict(
        principal=principal,
        idempotency_key=key,
        image_pair_id=pair_id,
        model_artifact_id=artifact_id,
        quantification_paradigm="paradigm_1_end_to_end",
        runtime_config={},
        config_sha256="a" * 64,
    )
    args.update(changes)
    return service.enqueue(**args)


def test_idempotency_and_validation(queue_env):
    first = enqueue(queue_env)
    same = enqueue(queue_env)
    assert (same.job_id, same.run_id, same.replayed) == (first.job_id, first.run_id, True)
    with pytest.raises(IdempotencyKeyReuse):
        enqueue(queue_env, runtime_config={"different": True})
    assert enqueue(queue_env, "second").run_id != first.run_id
    with pytest.raises(JobRequestError):
        enqueue(queue_env, "parent", parent_masks_source_run_id=uuid4())
    with queue_env[0].begin() as conn:
        conn.execute(ModelArtifact.__table__.update().values(retired_at=NOW))
    with pytest.raises(JobRequestError):
        enqueue(queue_env, "retired")


def test_concurrent_enqueue_and_claim(queue_env):
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: enqueue(queue_env, "racing"), range(2)))
    assert results[0].run_id == results[1].run_id
    assert sorted(r.replayed for r in results) == [False, True]
    service = queue_env[1]
    with ThreadPoolExecutor(max_workers=2) as pool:
        claims = list(pool.map(lambda worker: service.claim_next(worker), ("w1", "w2")))
    assert sum(c is not None for c in claims) == 1
    claim = next(c for c in claims if c is not None)
    assert claim.lease_generation == claim.attempt_no == 1
    with queue_env[0].connect() as conn:
        attempts = conn.execute(select(JobAttempt.__table__)).all()
    assert len(attempts) == 1


def test_concurrent_conflicting_enqueue(queue_env):
    def submit(value):
        try:
            return enqueue(queue_env, "conflicting", runtime_config={"conf_threshold": value})
        except IdempotencyKeyReuse as exc:
            return exc

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(submit, (0.4, 0.5)))
    assert sum(isinstance(item, IdempotencyKeyReuse) for item in results) == 1
    assert sum(getattr(item, "status", None) == "queued" for item in results) == 1


def test_expiry_fence_reclaim_and_publish(queue_env):
    enqueue(queue_env)
    engine, service = queue_env[:2]
    old = service.claim_next("old", ttl_ms=0)
    assert old is not None
    published = []
    assert service.renew(old) is False
    assert service.complete(old, lambda _: published.append(True)) is False
    assert not published
    with engine.connect() as conn:
        assert conn.execute(select(JobAttempt.ended_at)).scalar_one() is None
    assert service.sweep_expired() == 1
    assert service.sweep_expired() == 0
    with engine.begin() as conn:
        conn.execute(JobQueue.__table__.update().values(next_attempt_at_ms=0))
    new = service.claim_next("new")
    assert new and new.lease_generation == 2 and new.run_id == old.run_id
    assert service.renew(old) is False
    assert service.fail(old, permanent=True, error="stale") is False
    assert service.complete(old, lambda _: published.append(True)) is False
    assert service.complete(new, lambda _: published.append(True)) is True
    assert published == [True]
    with engine.connect() as conn:
        rows = (
            conn.execute(select(JobAttempt.outcome).order_by(JobAttempt.attempt_no)).scalars().all()
        )
    assert rows == ["lease_expired", "succeeded"]


def test_complete_rollback(queue_env):
    enqueue(queue_env)
    engine, service = queue_env[:2]
    claimed = service.claim_next("worker")

    def broken(session):
        session.execute(
            Asset.__table__.insert().values(
                sha256="e" * 64,
                first_registered_role="artifact",
                media_type="application/octet-stream",
                byte_size=1,
                storage_backend="local_fs",
                created_at=NOW,
            )
        )
        raise RuntimeError("publish failed")

    with pytest.raises(RuntimeError):
        service.complete(claimed, broken)
    with engine.connect() as conn:
        assert conn.execute(select(JobQueue.status)).scalar_one() == "running"
        assert conn.execute(select(JobAttempt.ended_at)).scalar_one() is None
        assert (
            conn.execute(select(Asset.sha256).where(Asset.sha256 == "e" * 64)).scalar_one_or_none()
            is None
        )


def test_failure_paths(queue_env):
    enqueue(queue_env)
    engine, service = queue_env[:2]
    claimed = service.claim_next("worker")
    assert service.fail(claimed, permanent=False, error="temporary")
    assert service.claim_next("early") is None
    with engine.connect() as conn:
        row = conn.execute(select(JobQueue.__table__)).mappings().one()
        assert row["status"] == "queued"
        assert row["last_error_class"] == "transient"
    with engine.begin() as conn:
        conn.execute(JobQueue.__table__.update().values(next_attempt_at_ms=0))
    second = service.claim_next("worker2")
    assert service.fail(second, permanent=True, error="permanent")
    with engine.connect() as conn:
        assert conn.execute(select(JobQueue.status)).scalar_one() == "failed"
        assert conn.execute(
            select(JobAttempt.outcome).order_by(JobAttempt.attempt_no)
        ).scalars().all() == ["failed_transient", "failed_permanent"]


def test_settings():
    settings = Settings(_env_file=None)
    assert (
        settings.lease_ttl_seconds,
        settings.heartbeat_seconds,
        settings.poll_seconds,
        settings.max_attempts,
        settings.retry_backoff_base_seconds,
    ) == (120, 40, 2, 3, 10)
    with pytest.raises(ValueError):
        Settings(_env_file=None, heartbeat_seconds=41)
    with pytest.raises(ValueError):
        Settings(_env_file=None, lease_ttl_seconds=0)


def test_principal_namespace_and_queue_protection(queue_env):
    engine, service, principal, pair_id, artifact_id = queue_env
    first = enqueue(queue_env, "shared")
    with engine.connect() as conn:
        second_user = (
            conn.execute(select(User.id).where(User.id != principal.user_id)).scalars().first()
        )
    other = service.enqueue(
        principal=SimpleNamespace(user_id=second_user, device_id=None),
        idempotency_key="shared",
        image_pair_id=pair_id,
        model_artifact_id=artifact_id,
        quantification_paradigm="paradigm_1_end_to_end",
        runtime_config={},
        config_sha256="a" * 64,
    )
    assert other.job_id != first.job_id
    with pytest.raises(DBAPIError), engine.begin() as conn:
        conn.execute(
            JobQueue.__table__.update().where(JobQueue.id == first.job_id).values(run_id=uuid4())
        )
    with pytest.raises(DBAPIError), engine.begin() as conn:
        conn.execute(JobQueue.__table__.delete().where(JobQueue.id == first.job_id))
    claim = service.claim_next("protect")
    assert claim is not None
    with pytest.raises(DBAPIError), engine.begin() as conn:
        conn.execute(JobAttempt.__table__.delete())
    assert service.complete(claim, lambda _: None)
    with pytest.raises(DBAPIError), engine.begin() as conn:
        conn.execute(
            JobQueue.__table__.update().where(JobQueue.id == claim.job_id).values(status="failed")
        )
    with pytest.raises(DBAPIError), engine.begin() as conn:
        conn.execute(
            JobAttempt.__table__.update()
            .where(JobAttempt.job_id == claim.job_id)
            .values(error_message="changed")
        )


def test_max_attempts_and_restart_recovery(queue_env):
    engine, service = queue_env[:2]
    original = enqueue(queue_env)
    for generation in (1, 2, 3):
        claim = service.claim_next(f"worker-{generation}", ttl_ms=0)
        assert claim and claim.run_id == original.run_id
        assert service.sweep_expired() == 1
        if generation < 3:
            with engine.begin() as conn:
                conn.execute(JobQueue.__table__.update().values(next_attempt_at_ms=0))
    with engine.connect() as conn:
        assert conn.execute(select(JobQueue.status)).scalar_one() == "failed"
        assert (
            conn.execute(select(JobAttempt.outcome).order_by(JobAttempt.attempt_no)).scalars().all()
            == ["lease_expired"] * 3
        )


def test_restart_after_expiry(queue_env):
    engine, service = queue_env[:2]
    original = enqueue(queue_env)
    first = service.claim_next("lost-worker", ttl_ms=0)
    assert first
    url = engine.url.render_as_string(hide_password=False)
    engine.dispose()
    fresh_engine = create_db_engine(url)
    try:
        fresh_service = JobQueueService(fresh_engine)
        assert fresh_service.sweep_expired() == 1
        with fresh_engine.begin() as conn:
            conn.execute(JobQueue.__table__.update().values(next_attempt_at_ms=0))
        second = fresh_service.claim_next("restarted-worker")
        assert second and second.run_id == original.run_id and second.attempt_no == 2
        assert fresh_service.complete(second, lambda _: None)
        with fresh_engine.connect() as conn:
            assert conn.execute(
                select(JobAttempt.outcome).order_by(JobAttempt.attempt_no)
            ).scalars().all() == ["lease_expired", "succeeded"]
    finally:
        fresh_engine.dispose()


def test_compiled_deadline_operators():
    from sqlalchemy import column, select
    from sqlalchemy.dialects import postgresql, sqlite

    from app.db.clock import db_now_ms

    lease = column("lease_expires_at_ms")
    for dialect in (sqlite.dialect(), postgresql.dialect()):
        live = str(select(lease).where(lease > db_now_ms()).compile(dialect=dialect))
        expired = str(select(lease).where(lease <= db_now_ms()).compile(dialect=dialect))
        assert "lease_expires_at_ms >" in live
        assert "lease_expires_at_ms <=" in expired


def test_transient_exhaustion(queue_env):
    engine, service = queue_env[:2]
    service.settings = Settings(_env_file=None, max_attempts=1)
    enqueue(queue_env)
    claimed = service.claim_next("once")
    assert claimed and service.fail(claimed, permanent=False, error="last try")
    with engine.connect() as conn:
        assert conn.execute(select(JobQueue.status)).scalar_one() == "failed"
        assert conn.execute(select(JobAttempt.outcome)).scalar_one() == "failed_transient"


def test_postgres_runtime_role_drives_full_lifecycle(queue_env):
    """The least-privilege runtime role can run every queue transition (PD-04 grants)."""
    engine = queue_env[0]
    if engine.dialect.name != "postgresql":
        pytest.skip("Runtime-role grants exist only on PostgreSQL.")
    runtime = create_db_engine(engine.url.render_as_string(hide_password=False))

    @event.listens_for(runtime, "connect")
    def _set_runtime_role(dbapi_connection, _record):
        cursor = dbapi_connection.cursor()
        cursor.execute("SET ROLE gv_runtime")
        cursor.close()
        dbapi_connection.commit()

    try:
        service = JobQueueService(runtime)
        env = (runtime, service, *queue_env[2:])
        assert not enqueue(env, "runtime").replayed
        assert enqueue(env, "runtime").replayed
        first = service.claim_next("w1")
        assert first and service.renew(first)
        assert service.fail(first, permanent=False, error="transient")
        with runtime.begin() as conn:
            conn.execute(JobQueue.__table__.update().values(next_attempt_at_ms=0))
        assert service.claim_next("w2", ttl_ms=0)
        assert service.sweep_expired() == 1
        with runtime.begin() as conn:
            conn.execute(JobQueue.__table__.update().values(next_attempt_at_ms=0))
        third = service.claim_next("w3")
        assert third and service.complete(third, lambda _session: None)
        with runtime.connect() as conn:
            assert conn.exec_driver_sql("SELECT current_user").scalar() == "gv_runtime"
            outcomes = (
                conn.execute(select(JobAttempt.outcome).order_by(JobAttempt.attempt_no))
                .scalars()
                .all()
            )
            assert outcomes == ["failed_transient", "lease_expired", "succeeded"]
            with pytest.raises(DBAPIError):
                conn.execute(JobAttempt.__table__.delete())
    finally:
        runtime.dispose()
