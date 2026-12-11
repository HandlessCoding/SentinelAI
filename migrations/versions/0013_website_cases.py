"""Persist explicitly opened company-scoped website cases and reports."""

import sqlalchemy as sa
from alembic import op

revision = "0013_website_cases"
down_revision = "0012_website_notices"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "website_cases",
        sa.Column("workspace_id", sa.Uuid(), primary_key=True),
        sa.Column("alert_id", sa.Uuid(), primary_key=True),
        sa.Column("id", sa.Uuid(), unique=True, nullable=False),
        sa.Column("template", sa.String(16), nullable=False),
        sa.Column("facts", sa.JSON(), nullable=False),
        sa.Column("opened_by", sa.Uuid(), nullable=False),
        sa.Column("reviewed_by", sa.Uuid()),
        sa.Column("closed_by", sa.Uuid()),
        sa.Column("evidence_approved_by", sa.Uuid()),
        sa.Column("verdict", sa.String(24)),
        sa.Column("impact", sa.String(24)),
        sa.Column("action", sa.String(500)),
        sa.ForeignKeyConstraint(["workspace_id", "alert_id"], ["website_alert_groups.workspace_id", "website_alert_groups.id"],
                                name="fk_website_case_alert"),
        sa.CheckConstraint("template IN ('sign_in', 'other')", name="ck_website_case_template"),
    )


def downgrade():
    op.drop_table("website_cases")
