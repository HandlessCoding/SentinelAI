"""Store optional score explanations separately from the alert queue."""

import sqlalchemy as sa
from alembic import op

revision = "0006_alert_explanations"
down_revision = "0005_upload_jobs"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "alert_explanations",
        sa.Column("alert_id", sa.Uuid(), sa.ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("summary", sa.JSON(), nullable=False),
    )


def downgrade():
    op.drop_table("alert_explanations")
