"""M0 empty baseline revision (WG-1).

Creates no GrainVision domain tables, roles, grants, or RLS policies;
initializes Alembic's own alembic_version tracking table only.

Revision ID: 0000_baseline
Revises:
Create Date: 2026-12-03 00:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

# revision identifiers, used by Alembic.
revision: str = "0000_baseline"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Intentional no-op baseline (M0)."""
    pass


def downgrade() -> None:
    """Intentional no-op baseline (M0)."""
    pass
