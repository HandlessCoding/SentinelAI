"""Store resumable upload jobs and their prepared chunks."""

import sqlalchemy as sa
from alembic import op

revision = "0005_upload_jobs"
down_revision = "0004_zeek_browsing"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "upload_jobs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("source_digest", sa.String(length=64), nullable=False),
        sa.Column("chunk_count", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("record_count", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("sealed_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("chunk_count >= 0", name="ck_upload_jobs_chunk_count"),
        sa.CheckConstraint("record_count >= chunk_count", name="ck_upload_jobs_record_count"),
    )
    op.create_table(
        "upload_chunks",
        sa.Column("job_id", sa.Uuid(), sa.ForeignKey("upload_jobs.id"), primary_key=True),
        sa.Column("ordinal", sa.BigInteger(), primary_key=True),
        sa.Column("request_sha256", sa.String(64), nullable=False),
        sa.Column("first_record", sa.BigInteger(), nullable=False),
        sa.Column("record_count", sa.Integer(), nullable=False),
        sa.Column("records", sa.JSON(none_as_null=True)),
        sa.Column("predictions", sa.JSON(none_as_null=True)),
        sa.Column("model_version", sa.String(80)),
        sa.Column("decision_threshold", sa.Double()),
        sa.Column("failure_code", sa.String(40)),
        sa.Column("status", sa.String(12), nullable=False, server_default="queued"),
        sa.CheckConstraint("ordinal > 0", name="ck_upload_chunks_ordinal"),
        sa.CheckConstraint("record_count BETWEEN 1 AND 100", name="ck_upload_chunks_record_count"),
        sa.CheckConstraint("status IN ('queued', 'running', 'succeeded', 'failed')", name="ck_upload_chunks_status"),
    )

    op.create_index("ix_upload_chunks_queue", "upload_chunks", ["status", "job_id", "ordinal"])


def downgrade():
    op.drop_table("upload_chunks")
    op.drop_table("upload_jobs")
