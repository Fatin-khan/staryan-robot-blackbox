"""Add organization and site resources with legacy ID backfill."""

import sqlalchemy as sa

from alembic import op

revision: str = "2026102401"
down_revision: str | None = "2026102301"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "organizations",
        sa.Column("organization_id", sa.String(36), primary_key=True),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True),
            nullable=False, server_default=sa.func.now()
        ),
    )
    op.create_table(
        "sites",
        sa.Column("site_id", sa.String(36), primary_key=True),
        sa.Column("organization_id", sa.String(36), nullable=True),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True),
            nullable=False, server_default=sa.func.now()
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"], ["organizations.organization_id"],
            name="fk_sites_organization_id_organizations"
        ),
    )
    op.create_index("ix_sites_organization_id", "sites", ["organization_id"])

    # Preserve existing assignments by creating clearly named placeholder records.
    op.execute(sa.text("""
        INSERT INTO organizations (organization_id, name)
        SELECT DISTINCT r.organization_id, 'Imported organization ' || r.organization_id
        FROM robots AS r
        WHERE r.organization_id IS NOT NULL
          AND NOT EXISTS (
              SELECT 1 FROM organizations AS o
              WHERE o.organization_id = r.organization_id
          )
    """))
    op.execute(sa.text("""
        INSERT INTO sites (site_id, organization_id, name)
        SELECT DISTINCT r.site_id, NULL, 'Imported site ' || r.site_id
        FROM robots AS r
        WHERE r.site_id IS NOT NULL
          AND NOT EXISTS (
              SELECT 1 FROM sites AS s WHERE s.site_id = r.site_id
          )
    """))

    with op.batch_alter_table("robots") as batch_op:
        batch_op.create_foreign_key(
            "fk_robots_organization_id_organizations",
            "organizations", ["organization_id"], ["organization_id"]
        )
        batch_op.create_foreign_key(
            "fk_robots_site_id_sites", "sites", ["site_id"], ["site_id"]
        )


def downgrade() -> None:
    raise RuntimeError(
        "Forward-only migration: organization and site identity data must not be dropped."
    )
