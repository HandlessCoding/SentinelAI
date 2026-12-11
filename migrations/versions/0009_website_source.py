"""Add one allowlisted website event source per company workspace."""

import sqlalchemy as sa
from alembic import op

revision = "0009_website_source"
down_revision = "0008_company_workspaces"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "website_sources",
        sa.Column("workspace_id", sa.Uuid(), sa.ForeignKey("company_workspaces.id"), primary_key=True),
        sa.Column("token_digest", sa.String(64), nullable=False),
        sa.Column("last_heartbeat", sa.DateTime(timezone=True)),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
    )
    op.create_table(
        "website_events",
        sa.Column("workspace_id", sa.Uuid(), sa.ForeignKey("website_sources.workspace_id"), primary_key=True),
        sa.Column("event_id", sa.Uuid(), primary_key=True),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("method", sa.String(8), nullable=False),
        sa.Column("route", sa.String(16), nullable=False),
        sa.Column("status", sa.Integer(), nullable=False),
        sa.Column("outcome", sa.String(24)),
        sa.CheckConstraint("status BETWEEN 100 AND 599", name="ck_website_events_status"),
    )
    op.create_index("ix_website_events_workspace_time", "website_events", ["workspace_id", "occurred_at"])


def downgrade():
    op.drop_index("ix_website_events_workspace_time", table_name="website_events")
    op.drop_table("website_events")
    op.drop_table("website_sources")
