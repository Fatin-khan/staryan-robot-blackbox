"""Add alert associations to incidents."""

from alembic import op
import sqlalchemy as sa

revision: str = "2026102102"
down_revision: str | None = "2026102101"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "incident_alerts",
        sa.Column("association_id", sa.String(36), primary_key=True),
        sa.Column(
            "incident_id",
            sa.String(36),
            sa.ForeignKey("incidents.incident_id"),
            nullable=False,
        ),
        sa.Column("source_kind", sa.String(24), nullable=False),
        sa.Column("alert_id", sa.String(36), nullable=False),
        sa.Column("linked_by", sa.String(36), nullable=False),
        sa.Column(
            "linked_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.UniqueConstraint(
            "incident_id",
            "source_kind",
            "alert_id",
            name="uq_incident_alert_source",
        ),
    )
    op.create_index(
        "ix_incident_alerts_incident_id",
        "incident_alerts",
        ["incident_id"],
    )


def downgrade() -> None:
    raise RuntimeError(
        "Forward-only migration: incident investigation records must not be dropped."
    )