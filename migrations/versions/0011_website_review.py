"""Add company-managed high-alert review and auditing."""

import sqlalchemy as sa
from alembic import op

revision = "0011_website_review"
down_revision = "0010_website_alerts"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("company_workspaces", sa.Column("reviewer_minimum", sa.Integer(), server_default="1", nullable=False))
    op.create_check_constraint("ck_workspace_reviewer_minimum", "company_workspaces", "reviewer_minimum BETWEEN 1 AND 10")
    op.add_column("website_alert_groups", sa.Column("reviewer_floor", sa.Integer(), server_default="1", nullable=False))
    op.create_check_constraint("ck_website_alert_group_floor", "website_alert_groups", "reviewer_floor BETWEEN 1 AND 10")
    op.create_table(
        "website_alert_dispositions",
        sa.Column("workspace_id", sa.Uuid(), primary_key=True),
        sa.Column("alert_id", sa.Uuid(), primary_key=True),
        sa.Column("proposal_id", sa.Uuid(), nullable=False, unique=True),
        sa.Column("action", sa.String(12), nullable=False),
        sa.Column("reason", sa.String(500), nullable=False),
        sa.Column("completion_required", sa.Integer()),
        sa.Column("completed", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.ForeignKeyConstraint(["workspace_id", "alert_id"],
                                ["website_alert_groups.workspace_id", "website_alert_groups.id"],
                                name="fk_website_disposition_alert"),
        sa.CheckConstraint("action IN ('close', 'dismiss', 'downgrade')", name="ck_website_disposition_action"),
    )
    op.create_table(
        "website_alert_votes",
        sa.Column("workspace_id", sa.Uuid(), sa.ForeignKey("company_workspaces.id"), primary_key=True),
        sa.Column("proposal_id", sa.Uuid(), primary_key=True),
        sa.Column("reviewer_id", sa.Uuid(), primary_key=True),
        sa.Column("revoked", sa.Boolean(), server_default=sa.text("false"), nullable=False),
    )
    op.create_index("ix_website_alert_votes_reviewer", "website_alert_votes", ["workspace_id", "reviewer_id"])
    op.create_table(
        "website_review_audit",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("workspace_id", sa.Uuid(), sa.ForeignKey("company_workspaces.id"), nullable=False),
        sa.Column("alert_id", sa.Uuid()),
        sa.Column("actor_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(24), nullable=False),
        sa.Column("detail", sa.JSON(), nullable=False),
    )
    op.create_index("ix_website_review_audit_alert", "website_review_audit", ["workspace_id", "alert_id", "id"])


def downgrade():
    op.drop_table("website_review_audit")
    op.drop_table("website_alert_votes")
    op.drop_table("website_alert_dispositions")
    op.drop_constraint("ck_website_alert_group_floor", "website_alert_groups", type_="check")
    op.drop_column("website_alert_groups", "reviewer_floor")
    op.drop_constraint("ck_workspace_reviewer_minimum", "company_workspaces", type_="check")
    op.drop_column("company_workspaces", "reviewer_minimum")
