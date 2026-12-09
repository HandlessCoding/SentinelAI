"""Track resumable upload lifecycle without deleting earlier results."""

import sqlalchemy as sa
from alembic import op

revision = "0007_upload_checkpoint"
down_revision = "0006_alert_explanations"
branch_labels = None
depends_on = None


def upgrade():
    for name in ("finished_at", "discarded_at"):
        op.add_column("upload_jobs", sa.Column(name, sa.DateTime(timezone=True)))
    op.add_column("upload_jobs", sa.Column("scored_records", sa.BigInteger(), server_default="0", nullable=False))
    for name in ("flagged_only", "csv_v2"):
        op.add_column("upload_jobs", sa.Column(name, sa.Boolean(), server_default=sa.false(), nullable=False))
    op.execute("""
        UPDATE upload_jobs AS job
        SET scored_records = scored.total,
            finished_at = CASE WHEN scored.total = job.record_count THEN job.sealed_at END
        FROM (
            SELECT job_id, SUM(record_count) AS total FROM upload_chunks
            WHERE status = 'succeeded' GROUP BY job_id
        ) AS scored
        WHERE scored.job_id = job.id
    """)
    op.create_index(
        "ix_upload_jobs_unfinished", "upload_jobs", ["created_at", "id"],
        postgresql_where=sa.text("finished_at IS NULL AND discarded_at IS NULL"),
    )


def downgrade():
    op.drop_index("ix_upload_jobs_unfinished", table_name="upload_jobs")
    for name in ("csv_v2", "flagged_only", "scored_records", "discarded_at", "finished_at"):
        op.drop_column("upload_jobs", name)
