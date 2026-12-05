"""Allow the supported RBAC roles."""

from alembic import op
import sqlalchemy as sa

revision: str = "2026102301"
down_revision: str | None = "2026102201"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Remove the old constraint before converting any legacy role values.
    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_constraint("ck_users_role", type_="check")

    op.execute(
        sa.text("UPDATE users SET role = 'viewer' WHERE role = 'user'")
    )

    with op.batch_alter_table("users") as batch_op:
        batch_op.create_check_constraint(
            "ck_users_role",
            "role IN ('admin', 'analyst', 'viewer')",
        )


def downgrade() -> None:
    raise RuntimeError(
        "Forward-only migration: RBAC role changes must not be reversed automatically."
    )
