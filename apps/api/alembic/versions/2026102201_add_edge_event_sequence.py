"""Persist the last accepted event sequence for each Edge Node."""

from alembic import op
import sqlalchemy as sa

revision: str = "2026102201"
down_revision: str | None = "2026102102"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "edge_nodes",
        sa.Column("last_event_sequence", sa.Integer(), nullable=True),
    )


def downgrade() -> None:
    raise RuntimeError(
        "Forward-only migration: accepted Edge event sequence state must not be dropped."
    )
