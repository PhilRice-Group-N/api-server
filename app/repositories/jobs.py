"""Fenced SQL transitions for the durable job queue."""

from __future__ import annotations

from uuid import UUID, uuid4

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.db.clock import db_now_ms
from app.db.utc import utc_now
from app.models.analysis import JobAttempt, JobQueue

_J = JobQueue.__table__
_A = JobAttempt.__table__


def by_key(session: Session, key: str):
    return session.execute(select(_J).where(_J.c.idempotency_key == key)).mappings().one_or_none()


def lock_job(session: Session, job_id: UUID):
    query = select(_J).where(_J.c.id == job_id)
    if session.bind.dialect.name == "postgresql":
        query = query.with_for_update()
    return session.execute(query).mappings().one_or_none()


def claim(session: Session, lease_id: str, ttl_ms: int):
    if ttl_ms < 0:
        raise ValueError("ttl_ms must be nonnegative")
    query = (
        select(_J.c.id)
        .where(
            _J.c.status == "queued",
            _J.c.next_attempt_at_ms <= db_now_ms(),
            _J.c.attempt_count < _J.c.max_attempts,
        )
        .order_by(_J.c.next_attempt_at_ms, _J.c.created_at)
        .limit(1)
    )
    if session.bind.dialect.name == "postgresql":
        query = query.with_for_update(skip_locked=True)
    job_id = session.execute(query).scalar_one_or_none()
    if job_id is None:
        return None
    row = session.execute(
        update(_J)
        .where(_J.c.id == job_id, _J.c.status == "queued", _J.c.attempt_count < _J.c.max_attempts)
        .values(
            status="running",
            worker_lease_id=lease_id,
            lease_generation=_J.c.lease_generation + 1,
            attempt_count=_J.c.attempt_count + 1,
            lease_expires_at_ms=db_now_ms() + ttl_ms,
            updated_at=utc_now(),
        )
        .returning(_J.c.id, _J.c.run_id, _J.c.lease_generation, _J.c.attempt_count)
    ).one_or_none()
    if row is None:
        return None
    session.execute(
        _A.insert().values(
            id=uuid4(),
            job_id=row.id,
            attempt_no=row.attempt_count,
            lease_generation=row.lease_generation,
            worker_lease_id=lease_id,
            started_at=utc_now(),
        )
    )
    return row


def fenced_update(session: Session, job_id: UUID, lease_id: str, generation: int, **values):
    lock_job(session, job_id)
    return session.execute(
        update(_J)
        .where(
            _J.c.id == job_id,
            _J.c.status == "running",
            _J.c.worker_lease_id == lease_id,
            _J.c.lease_generation == generation,
            _J.c.lease_expires_at_ms > db_now_ms(),
        )
        .values(**values)
        .returning(_J.c.id, _J.c.attempt_count)
    ).one_or_none()


def close_attempt(
    session: Session, job_id: UUID, generation: int, outcome: str, error_message: str | None = None
) -> None:
    result = session.execute(
        update(_A)
        .where(_A.c.job_id == job_id, _A.c.lease_generation == generation, _A.c.ended_at.is_(None))
        .values(ended_at=utc_now(), outcome=outcome, error_message=error_message)
    )
    if result.rowcount != 1:
        raise RuntimeError("matching open attempt missing")


def expired_candidates(session: Session, limit: int):
    return session.execute(
        select(_J.c.id, _J.c.lease_generation)
        .where(_J.c.status == "running", _J.c.lease_expires_at_ms <= db_now_ms())
        .order_by(_J.c.lease_expires_at_ms)
        .limit(limit)
    ).all()


def expire(session: Session, job_id: UUID, generation: int, backoff_ms: int):
    lock_job(session, job_id)
    job = session.execute(
        select(_J.c.attempt_count, _J.c.max_attempts).where(_J.c.id == job_id)
    ).one_or_none()
    if job is None:
        return None
    exhausted = job.attempt_count >= job.max_attempts
    row = session.execute(
        update(_J)
        .where(
            _J.c.id == job_id,
            _J.c.status == "running",
            _J.c.lease_generation == generation,
            _J.c.lease_expires_at_ms <= db_now_ms(),
        )
        .values(
            status="failed" if exhausted else "queued",
            worker_lease_id=None,
            lease_expires_at_ms=None,
            next_attempt_at_ms=db_now_ms() + backoff_ms,
            last_error="lease_expired",
            last_error_class="transient",
            updated_at=utc_now(),
            finished_at=utc_now() if exhausted else None,
        )
        .returning(_J.c.id)
    ).one_or_none()
    if row is not None:
        close_attempt(session, job_id, generation, "lease_expired", "lease_expired")
    return row
