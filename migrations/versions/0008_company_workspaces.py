"""Add company workspaces without changing legacy analyst records."""

import sqlalchemy as sa
from alembic import op

revision = "0008_company_workspaces"
down_revision = "0007_upload_checkpoint"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "company_workspaces",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("name", sa.String(100), nullable=False),
    )
    op.create_table(
        "workspace_members",
        sa.Column("workspace_id", sa.Uuid(), sa.ForeignKey("company_workspaces.id"), primary_key=True),
        sa.Column("user_id", sa.Uuid(), primary_key=True),
        sa.Column("role", sa.String(16), nullable=False),
        sa.Column("high_alert_reviewer", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.CheckConstraint("role IN ('admin', 'analyst', 'trainee')", name="ck_workspace_members_role"),
        sa.CheckConstraint("role <> 'trainee' OR NOT high_alert_reviewer", name="ck_workspace_members_reviewer"),
    )
    op.create_table(
        "workspace_role_changes",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("workspace_id", sa.Uuid(), sa.ForeignKey("company_workspaces.id"), nullable=False),
        sa.Column("actor_id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("before_role", sa.String(16), nullable=False),
        sa.Column("after_role", sa.String(16), nullable=False),
        sa.Column("before_reviewer", sa.Boolean(), nullable=False),
        sa.Column("after_reviewer", sa.Boolean(), nullable=False),
        sa.Column("changed_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )


def downgrade():
    op.drop_table("workspace_role_changes")
    op.drop_table("workspace_members")
    op.drop_table("company_workspaces")
