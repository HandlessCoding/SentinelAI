"""Store first-high notices for the opt-in local inbox."""

import sqlalchemy as sa
from alembic import op

revision = "0012_website_notices"
down_revision = "0011_website_review"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "website_notice_recipients",
        sa.Column("workspace_id", sa.Uuid(), primary_key=True),
        sa.Column("user_id", sa.Uuid(), primary_key=True),
        sa.ForeignKeyConstraint(["workspace_id", "user_id"], ["workspace_members.workspace_id", "workspace_members.user_id"],
                                name="fk_website_notice_recipient_member"),
    )
    op.create_table(
        "website_notices",
        sa.Column("workspace_id", sa.Uuid(), primary_key=True),
        sa.Column("alert_id", sa.Uuid(), primary_key=True),
        sa.Column("recipient_id", sa.Uuid(), primary_key=True),
        sa.Column("state", sa.String(12), server_default="pending", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["workspace_id", "alert_id"], ["website_alert_groups.workspace_id", "website_alert_groups.id"],
                                name="fk_website_notice_alert"),
        sa.CheckConstraint("state IN ('pending', 'delivered', 'failed', 'cancelled')", name="ck_website_notice_state"),
    )
    op.create_index("ix_website_notices_queue", "website_notices", ["workspace_id", "state", "created_at"])


def downgrade():
    op.drop_table("website_notices")
    op.drop_table("website_notice_recipients")
