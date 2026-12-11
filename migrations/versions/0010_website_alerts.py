"""Persist scoped groups of website rule findings and their evidence."""

import sqlalchemy as sa
from alembic import op

revision = "0010_website_alerts"
down_revision = "0009_website_source"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "website_alert_groups",
        sa.Column("workspace_id", sa.Uuid(), sa.ForeignKey("website_sources.workspace_id"), primary_key=True),
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("bucket_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("outcome", sa.String(24), nullable=False),
        sa.Column("event_count", sa.BigInteger(), nullable=False),
        sa.UniqueConstraint("workspace_id", "bucket_start", "outcome", name="uq_website_alert_rule_bucket"),
        sa.CheckConstraint("event_count >= 1", name="ck_website_alert_group_count"),
    )
    op.create_index("ix_website_alert_groups_list", "website_alert_groups", ["workspace_id", "bucket_start", "id"])
    op.add_column("website_events", sa.Column("alert_group_id", sa.Uuid()))
    op.create_foreign_key(
        "fk_website_event_alert_group", "website_events", "website_alert_groups",
        ["workspace_id", "alert_group_id"], ["workspace_id", "id"],
    )
    op.create_index("ix_website_events_alert", "website_events", ["workspace_id", "alert_group_id", "event_id"])


def downgrade():
    op.drop_index("ix_website_events_alert", table_name="website_events")
    op.drop_constraint("fk_website_event_alert_group", "website_events", type_="foreignkey")
    op.drop_column("website_events", "alert_group_id")
    op.drop_index("ix_website_alert_groups_list", table_name="website_alert_groups")
    op.drop_table("website_alert_groups")
