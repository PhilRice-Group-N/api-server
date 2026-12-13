"""SQLAlchemy access to evaluation tables."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import CHAR, MetaData, Table, Uuid, insert, select, tuple_, update
from sqlalchemy.orm import Session


class EvaluationRepository:
    def __init__(self, session: Session) -> None:
        self.session = session
        bind = session.get_bind()
        schema = "gv" if bind.dialect.name == "postgresql" else None
        metadata = MetaData(schema=schema)
        self.tables = {
            name: Table(name, metadata, autoload_with=bind)
            for name in (
                "users",
                "image_pairs",
                "capture_sessions",
                "samples",
                "analysis_runs",
                "run_seals",
                "predicted_instances",
                "evaluators",
                "evaluator_assignments",
                "reference_kernels",
                "evaluator_submissions",
                "adjudications",
                "adjudication_inputs",
                "instance_reference_matches",
            )
        }
        if schema is None:
            for table in self.tables.values():
                for column in table.columns:
                    if isinstance(column.type, CHAR) and column.type.length == 32:
                        column.type = Uuid()

    def one(self, name: str, **filters):
        table = self.tables[name]
        query = select(table)
        for key, value in filters.items():
            query = query.where(table.c[key] == value)
        row = self.session.execute(query).mappings().first()
        return dict(row) if row else None

    def pair_for_update(self, pair_id):
        table = self.tables["image_pairs"]
        query = select(table).where(table.c.id == pair_id)
        if self.session.get_bind().dialect.name == "postgresql":
            query = query.with_for_update()
        row = self.session.execute(query).mappings().first()
        return dict(row) if row else None

    def assignment_for_update(self, assignment_id):
        table = self.tables["evaluator_assignments"]
        query = select(table).where(table.c.id == assignment_id)
        if self.session.get_bind().dialect.name == "postgresql":
            query = query.with_for_update()
        row = self.session.execute(query).mappings().first()
        return dict(row) if row else None

    def all(self, name: str, **filters):
        table = self.tables[name]
        query = select(table)
        for key, value in filters.items():
            query = query.where(table.c[key] == value)
        return [dict(row) for row in self.session.execute(query).mappings()]

    def add(self, name: str, **values):
        self.session.execute(insert(self.tables[name]).values(**values))

    def set(self, name: str, row_id, **values):
        table = self.tables[name]
        self.session.execute(update(table).where(table.c.id == row_id).values(**values))

    def assignments_page(
        self,
        evaluator_id: UUID,
        *,
        after: tuple[datetime, UUID] | None,
        limit: int,
    ) -> list[dict]:
        table = self.tables["evaluator_assignments"]
        query = select(
            table.c.id,
            table.c.image_pair_id,
            table.c.assignment_kind,
            table.c.status,
            table.c.assigned_at,
        ).where(
            table.c.evaluator_id == evaluator_id,
            table.c.status != "withdrawn",
        )
        if after is not None:
            after_at, after_id = after
            cursor_at = (
                after_at.astimezone(UTC).isoformat(" ")
                if self.session.get_bind().dialect.name == "sqlite"
                else after_at
            )
            query = query.where(tuple_(table.c.assigned_at, table.c.id) > (cursor_at, after_id))
        query = query.order_by(table.c.assigned_at, table.c.id).limit(limit + 1)
        return [dict(row) for row in self.session.execute(query).mappings()]
