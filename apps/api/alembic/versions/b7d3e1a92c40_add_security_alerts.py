"""Add persistent security alerts.

Revision ID: b7d3e1a92c40
Revises: cfa51cbff661
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "b7d3e1a92c40"
down_revision: Union[str, None] = "cfa51cbff661"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "security_alerts",
        sa.Column("alert_id", sa.String(length=36), nullable=False),
        sa.Column("event_id", sa.String(length=36), nullable=False),
        sa.Column("robot_id", sa.String(length=128), nullable=False),
        sa.Column("rule_id", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("summary", sa.String(length=256), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["event_id"],
            ["telemetry_events.event_id"],
        ),
        sa.PrimaryKeyConstraint("alert_id"),
        sa.UniqueConstraint(
            "event_id",
            "rule_id",
            name="uq_security_alert_event_rule",
        ),
    )
    op.create_index(
        "ix_security_alerts_event_id",
        "security_alerts",
        ["event_id"],
        unique=False,
    )
    op.create_index(
        "ix_security_alerts_robot_id",
        "security_alerts",
        ["robot_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_security_alerts_robot_id", table_name="security_alerts")
    op.drop_index("ix_security_alerts_event_id", table_name="security_alerts")
    op.drop_table("security_alerts")
