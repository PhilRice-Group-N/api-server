"""Allow sealed edge imports without queue jobs."""

import sqlalchemy as sa

from alembic import op

revision = "0006_edge_import"
down_revision = "0005_device_sync"
branch_labels = None
depends_on = None


def _sqlite_guard() -> None:
    for action in ("update", "delete"):
        op.execute(
            f"CREATE TRIGGER analysis_runs_no_{action} BEFORE {action.upper()} ON analysis_runs "
            "BEGIN SELECT RAISE(ABORT, 'result is immutable'); END"
        )


def upgrade() -> None:
    sqlite = op.get_context().dialect.name == "sqlite"
    if sqlite:
        op.execute("DROP TRIGGER analysis_runs_no_update")
        op.execute("DROP TRIGGER analysis_runs_no_delete")
    with op.batch_alter_table("analysis_runs", schema=None if sqlite else "gv") as batch:
        batch.add_column(
            sa.Column("origin", sa.Text(), nullable=False, server_default="server_worker")
        )
        batch.alter_column("job_id", existing_type=sa.Uuid(), nullable=True)
        batch.create_check_constraint(
            "ck_analysis_run_origin_job", "(origin = 'server_worker') = (job_id IS NOT NULL)"
        )
    if sqlite:
        _sqlite_guard()


def downgrade() -> None:
    sqlite = op.get_context().dialect.name == "sqlite"
    if sqlite:
        op.execute("DROP TRIGGER analysis_runs_no_update")
        op.execute("DROP TRIGGER analysis_runs_no_delete")
    with op.batch_alter_table("analysis_runs", schema=None if sqlite else "gv") as batch:
        batch.drop_constraint("ck_analysis_run_origin_job", type_="check")
        batch.alter_column("job_id", existing_type=sa.Uuid(), nullable=False)
        batch.drop_column("origin")
    if sqlite:
        _sqlite_guard()
