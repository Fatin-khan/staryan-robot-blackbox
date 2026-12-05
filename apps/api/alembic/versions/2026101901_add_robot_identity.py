"""Add robots, one-time Edge enrollment, Edge identities, and audit logs."""

from alembic import op
import sqlalchemy as sa

revision: str = "2026101901"
down_revision: str | None = "2026101801"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "robots",
        sa.Column("robot_id", sa.String(36), primary_key=True),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("organization_id", sa.String(36), nullable=True),
        sa.Column("site_id", sa.String(36), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )

    op.create_table(
        "edge_enrollment_tokens",
        sa.Column("token_id", sa.String(36), primary_key=True),
        sa.Column("robot_id", sa.String(36), sa.ForeignKey("robots.robot_id"), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("issued_by", sa.String(36), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_edge_enrollment_tokens_robot_id", "edge_enrollment_tokens", ["robot_id"])

    op.create_table(
        "edge_nodes",
        sa.Column("edge_node_id", sa.String(36), primary_key=True),
        sa.Column("robot_id", sa.String(36), sa.ForeignKey("robots.robot_id"), nullable=False),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("public_key", sa.String(128), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("enrolled_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("last_heartbeat_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_edge_nodes_robot_id", "edge_nodes", ["robot_id"])

    op.create_table(
        "identity_audit_logs",
        sa.Column("audit_id", sa.String(36), primary_key=True),
        sa.Column("actor_id", sa.String(36), nullable=False),
        sa.Column("action", sa.String(64), nullable=False),
        sa.Column("subject_id", sa.String(36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )


def downgrade() -> None:
    op.drop_table("identity_audit_logs")
    op.drop_index("ix_edge_nodes_robot_id", table_name="edge_nodes")
    op.drop_table("edge_nodes")
    op.drop_index("ix_edge_enrollment_tokens_robot_id", table_name="edge_enrollment_tokens")
    op.drop_table("edge_enrollment_tokens")
    op.drop_table("robots")
