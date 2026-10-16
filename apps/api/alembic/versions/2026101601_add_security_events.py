"""Add dedicated storage for contract-validated security events.

Revision ID: 2026101601
Revises: b7d3e1a92c40
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "2026101601"
down_revision: str | None = "b7d3e1a92c40"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "security_events",
        sa.Column("event_id", sa.String(length=36), nullable=False),
        sa.Column("event_document", sa.JSON(), nullable=False),
        sa.Column(
            "received_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("event_id"),
    )


def downgrade() -> None:
    raise RuntimeError(
        "This migration is intentionally forward-only. "
        "Do not downgrade or drop security_events without a separately approved data plan."
    )
