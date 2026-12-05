"""Add alert records for contract-validated security events."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "2026102001"
down_revision: str | None = "2026101901"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "security_event_alerts",
        sa.Column("alert_id", sa.String(length=36), nullable=False),
        sa.Column(
            "event_id",
            sa.String(length=36),
            sa.ForeignKey("security_events.event_id"),
            nullable=False,
        ),
        sa.Column("robot_id", sa.String(length=36), nullable=True),
        sa.Column("rule_id", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("summary", sa.String(length=256), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("alert_id"),
        sa.UniqueConstraint(
            "event_id",
            "rule_id",
            name="uq_security_event_alert_event_rule",
        ),
    )
    op.create_index(
        "ix_security_event_alerts_event_id",
        "security_event_alerts",
        ["event_id"],
    )
    op.create_index(
        "ix_security_event_alerts_robot_id",
        "security_event_alerts",
        ["robot_id"],
    )


def downgrade() -> None:
    raise RuntimeError(
        "This migration is intentionally forward-only. "
        "Do not remove security-event alerts without a separately approved data plan."
    )
