"""Relational records for prediction batches and analyst investigations."""

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Double,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


class PredictionBatch(Base):
    __tablename__ = "prediction_batches"
    __table_args__ = (
        UniqueConstraint("idempotency_key", name="uq_prediction_batches_idempotency_key"),
        CheckConstraint("record_count BETWEEN 1 AND 100", name="ck_prediction_batches_record_count"),
        CheckConstraint("decision_threshold BETWEEN 0 AND 1", name="ck_prediction_batches_threshold"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    idempotency_key: Mapped[str] = mapped_column(String(128))
    request_sha256: Mapped[str] = mapped_column(String(64))
    record_count: Mapped[int]
    model_version: Mapped[str] = mapped_column(String(80))
    decision_threshold: Mapped[float] = mapped_column(Double)
    prediction_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (
        CheckConstraint("status IN ('open', 'investigating', 'resolved')", name="ck_incidents_status"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    title: Mapped[str] = mapped_column(String(160))
    description: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16), server_default="open")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (
        UniqueConstraint("batch_id", "record_index", name="uq_alerts_batch_record"),
        CheckConstraint("record_index BETWEEN 0 AND 99", name="ck_alerts_record_index"),
        CheckConstraint("attack_probability BETWEEN 0 AND 1", name="ck_alerts_attack_probability"),
        Index("ix_alerts_incident_id", "incident_id"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    batch_id: Mapped[UUID] = mapped_column(ForeignKey("prediction_batches.id"))
    incident_id: Mapped[UUID | None] = mapped_column(ForeignKey("incidents.id"))
    record_index: Mapped[int]
    attack_probability: Mapped[float] = mapped_column(Double)


class AlertExplanation(Base):
    __tablename__ = "alert_explanations"

    alert_id: Mapped[UUID] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True)
    summary: Mapped[dict] = mapped_column(JSON)


class AnalystNote(Base):
    __tablename__ = "analyst_notes"
    __table_args__ = (Index("ix_analyst_notes_incident_id", "incident_id"),)

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    incident_id: Mapped[UUID] = mapped_column(ForeignKey("incidents.id"))
    author: Mapped[str] = mapped_column(String(80))
    text: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ZeekCapture(Base):
    __tablename__ = "zeek_captures"
    __table_args__ = (
        UniqueConstraint("pcap_sha256", name="uq_zeek_captures_pcap_sha256"),
        UniqueConstraint("conn_sha256", name="uq_zeek_captures_conn_sha256"),
        CheckConstraint(
            "(source IN ('authorized_lab', 'authorized_archive') AND flow_count BETWEEN 1 AND 10000 "
            "AND pcap_sha256 IS NOT NULL AND conn_sha256 IS NOT NULL) OR "
            "(source IN ('recorded_replay', 'connected_sensor') AND flow_count >= 0 "
            "AND pcap_sha256 IS NULL AND conn_sha256 IS NULL)", name="ck_zeek_captures_provenance",
        ),
    )

    capture_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    session_id: Mapped[str] = mapped_column(String(64))
    environment_id: Mapped[str] = mapped_column(String(64))
    observation_point: Mapped[str] = mapped_column(String(64))
    source: Mapped[str] = mapped_column(String(24))
    zeek_version: Mapped[str] = mapped_column(String(128))
    pcap_sha256: Mapped[str | None] = mapped_column(String(64))
    conn_sha256: Mapped[str | None] = mapped_column(String(64))
    manifest_sha256: Mapped[str] = mapped_column(String(64))
    flow_count: Mapped[int] = mapped_column(BigInteger)
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ZeekFlow(Base):
    __tablename__ = "zeek_flows"
    __table_args__ = (
        UniqueConstraint("capture_id", "source_row", name="uq_zeek_flows_source_row"),
        UniqueConstraint("capture_id", "stream_key", name="uq_zeek_flows_stream_key"),
        CheckConstraint("source_row > 0 AND timestamp_ns >= 0", name="ck_zeek_flows_provenance"),
        CheckConstraint("ground_truth IN ('benign', 'attack', 'unknown')", name="ck_zeek_flows_ground_truth"),
        Index("ix_zeek_flows_order", "timestamp_ns", "id"),
        Index("ix_zeek_flows_ingested", "ingested_at", "id"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    capture_id: Mapped[str] = mapped_column(ForeignKey("zeek_captures.capture_id"))
    source_row: Mapped[int] = mapped_column(BigInteger)
    stream_key: Mapped[str | None] = mapped_column(String(64))
    source_file: Mapped[str | None] = mapped_column(String(64))
    source_offset: Mapped[int | None] = mapped_column(BigInteger)
    ingested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    insert_xid: Mapped[str] = mapped_column(Text, server_default=text("pg_current_xact_id()::text"))
    timestamp_ns: Mapped[int] = mapped_column(BigInteger)
    proto: Mapped[str] = mapped_column(String(24))
    conn_state: Mapped[str | None] = mapped_column(String(24))
    service: Mapped[str | None] = mapped_column(String(1024))
    history: Mapped[str | None] = mapped_column(String(1024))
    orig_host: Mapped[str | None] = mapped_column(String(45))
    resp_host: Mapped[str | None] = mapped_column(String(45))
    orig_port: Mapped[int | None]
    resp_port: Mapped[int | None]
    duration_ns: Mapped[int | None] = mapped_column(BigInteger)
    orig_pkts: Mapped[int | None] = mapped_column(BigInteger)
    resp_pkts: Mapped[int | None] = mapped_column(BigInteger)
    orig_ip_bytes: Mapped[int | None] = mapped_column(BigInteger)
    resp_ip_bytes: Mapped[int | None] = mapped_column(BigInteger)
    orig_bytes: Mapped[int | None] = mapped_column(BigInteger)
    resp_bytes: Mapped[int | None] = mapped_column(BigInteger)
    missed_bytes: Mapped[int | None] = mapped_column(BigInteger)
    ground_truth: Mapped[str] = mapped_column(String(8))
    label_category: Mapped[str | None] = mapped_column(String(64))
    label_reason: Mapped[str] = mapped_column(String(40))
    rule_code: Mapped[str | None] = mapped_column(String(32))
    capture: Mapped[ZeekCapture] = relationship()

    @property
    def observed_at(self):
        seconds, nanos = divmod(self.timestamp_ns, 10**9)
        timestamp = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(seconds=seconds)
        return f"{timestamp:%Y-%m-%dT%H:%M:%S}.{nanos:09d}Z"

    @property
    def source(self):
        return self.capture.source


class ZeekStream(Base):
    __tablename__ = "zeek_streams"

    capture_id: Mapped[str] = mapped_column(ForeignKey("zeek_captures.capture_id"), primary_key=True)
    replay_capture_id: Mapped[str | None] = mapped_column(String(64))
    replay_conn_sha256: Mapped[str | None] = mapped_column(String(64))
    file_identity: Mapped[str | None] = mapped_column(String(64))
    last_drained_file: Mapped[str | None] = mapped_column(String(64))
    byte_offset: Mapped[int] = mapped_column(BigInteger, default=0)
    anchor: Mapped[str | None] = mapped_column(String(64))
    discarding: Mapped[bool] = mapped_column(Boolean, default=False)
    rows_seen: Mapped[int] = mapped_column(BigInteger, default=0)
    rejected_rows: Mapped[int] = mapped_column(BigInteger, default=0)
    duplicate_rows: Mapped[int] = mapped_column(BigInteger, default=0)
    backlog_bytes: Mapped[int | None] = mapped_column(BigInteger)
    status: Mapped[str] = mapped_column(String(24), default="starting")
    last_error: Mapped[str | None] = mapped_column(String(48))
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_ingested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    capture: Mapped[ZeekCapture] = relationship()


class UploadJob(Base):
    __tablename__ = "upload_jobs"
    __table_args__ = (
        CheckConstraint("chunk_count >= 0", name="ck_upload_jobs_chunk_count"),
        CheckConstraint("record_count >= chunk_count", name="ck_upload_jobs_record_count"),
        Index(
            "ix_upload_jobs_unfinished", "created_at", "id",
            postgresql_where=text("finished_at IS NULL AND discarded_at IS NULL"),
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    source_digest: Mapped[str] = mapped_column(String(64))
    chunk_count: Mapped[int] = mapped_column(BigInteger, server_default="0")
    record_count: Mapped[int] = mapped_column(BigInteger, server_default="0")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    sealed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    discarded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    scored_records: Mapped[int] = mapped_column(BigInteger, server_default="0")
    flagged_only: Mapped[bool] = mapped_column(server_default="false")
    csv_v2: Mapped[bool] = mapped_column(server_default="false")


class UploadChunk(Base):
    __tablename__ = "upload_chunks"
    __table_args__ = (
        CheckConstraint("ordinal > 0", name="ck_upload_chunks_ordinal"),
        CheckConstraint("record_count BETWEEN 1 AND 100", name="ck_upload_chunks_record_count"),
        CheckConstraint("status IN ('queued', 'running', 'succeeded', 'failed')", name="ck_upload_chunks_status"),
        Index("ix_upload_chunks_queue", "status", "job_id", "ordinal"),
    )

    job_id: Mapped[UUID] = mapped_column(ForeignKey("upload_jobs.id"), primary_key=True)
    ordinal: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    first_record: Mapped[int] = mapped_column(BigInteger)
    request_sha256: Mapped[str] = mapped_column(String(64))
    record_count: Mapped[int]
    records: Mapped[list[dict] | None] = mapped_column(JSON(none_as_null=True))
    predictions: Mapped[list[dict] | None] = mapped_column(JSON(none_as_null=True))
    model_version: Mapped[str | None] = mapped_column(String(80))
    decision_threshold: Mapped[float | None] = mapped_column(Double)
    failure_code: Mapped[str | None] = mapped_column(String(40))
    status: Mapped[str] = mapped_column(String(12), server_default="queued")


class CompanyWorkspace(Base):
    """Company boundary for website monitoring data."""

    __tablename__ = "company_workspaces"
    __table_args__ = (CheckConstraint("reviewer_minimum BETWEEN 1 AND 10", name="ck_workspace_reviewer_minimum"),)

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(100))
    reviewer_minimum: Mapped[int] = mapped_column(server_default=text("1"))


class WorkspaceMember(Base):
    """Current permissions for a verified account within one company."""

    __tablename__ = "workspace_members"
    __table_args__ = (
        CheckConstraint("role IN ('admin', 'analyst', 'trainee')", name="ck_workspace_members_role"),
        CheckConstraint("role <> 'trainee' OR NOT high_alert_reviewer", name="ck_workspace_members_reviewer"),
    )

    workspace_id: Mapped[UUID] = mapped_column(ForeignKey("company_workspaces.id"), primary_key=True)
    user_id: Mapped[UUID] = mapped_column(primary_key=True)
    role: Mapped[str] = mapped_column(String(16))
    high_alert_reviewer: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))


class WorkspaceRoleChange(Base):
    """Append-only record of a workspace role decision."""

    __tablename__ = "workspace_role_changes"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    workspace_id: Mapped[UUID] = mapped_column(ForeignKey("company_workspaces.id"))
    actor_id: Mapped[UUID]
    target_id: Mapped[UUID]
    before_role: Mapped[str] = mapped_column(String(16))
    after_role: Mapped[str] = mapped_column(String(16))
    before_reviewer: Mapped[bool]
    after_reviewer: Mapped[bool]
    changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class WebsiteSource(Base):
    """One test website log source per company workspace."""

    __tablename__ = "website_sources"

    workspace_id: Mapped[UUID] = mapped_column(ForeignKey("company_workspaces.id"), primary_key=True)
    token_digest: Mapped[str] = mapped_column(String(64))
    last_heartbeat: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class WebsiteEvent(Base):
    """Allowlisted website event fields; no raw HTTP content."""

    __tablename__ = "website_events"
    __table_args__ = (
        CheckConstraint("status BETWEEN 100 AND 599", name="ck_website_events_status"),
        Index("ix_website_events_workspace_time", "workspace_id", "occurred_at"),
        Index("ix_website_events_alert", "workspace_id", "alert_group_id", "event_id"),
        ForeignKeyConstraint(
            ["workspace_id", "alert_group_id"], ["website_alert_groups.workspace_id", "website_alert_groups.id"],
            name="fk_website_event_alert_group",
        ),
    )

    workspace_id: Mapped[UUID] = mapped_column(ForeignKey("website_sources.workspace_id"), primary_key=True)
    event_id: Mapped[UUID] = mapped_column(primary_key=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    method: Mapped[str] = mapped_column(String(8))
    route: Mapped[str] = mapped_column(String(16))
    status: Mapped[int]
    outcome: Mapped[str | None] = mapped_column(String(24))

    alert_group_id: Mapped[UUID | None]


class WebsiteAlertGroup(Base):
    """Version-one rule bucket; exposed as an alert once enough evidence exists."""

    __tablename__ = "website_alert_groups"
    __table_args__ = (
        UniqueConstraint("workspace_id", "bucket_start", "outcome", name="uq_website_alert_rule_bucket"),
        CheckConstraint("event_count >= 1", name="ck_website_alert_group_count"),
        CheckConstraint("reviewer_floor BETWEEN 1 AND 10", name="ck_website_alert_group_floor"),
        Index("ix_website_alert_groups_list", "workspace_id", "bucket_start", "id"),
    )

    workspace_id: Mapped[UUID] = mapped_column(ForeignKey("website_sources.workspace_id"), primary_key=True)
    id: Mapped[UUID] = mapped_column(primary_key=True)
    bucket_start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    outcome: Mapped[str] = mapped_column(String(24))
    event_count: Mapped[int] = mapped_column(BigInteger)
    reviewer_floor: Mapped[int] = mapped_column(server_default=text("1"))


class WebsiteAlertDisposition(Base):
    """The current proposal and final disposition, if approved."""

    __tablename__ = "website_alert_dispositions"
    __table_args__ = (
        ForeignKeyConstraint(
            ["workspace_id", "alert_id"], ["website_alert_groups.workspace_id", "website_alert_groups.id"],
            name="fk_website_disposition_alert",
        ),
        CheckConstraint("action IN ('close', 'dismiss', 'downgrade')", name="ck_website_disposition_action"),
    )

    workspace_id: Mapped[UUID] = mapped_column(primary_key=True)
    alert_id: Mapped[UUID] = mapped_column(primary_key=True)
    proposal_id: Mapped[UUID] = mapped_column(unique=True)
    action: Mapped[str] = mapped_column(String(12))
    reason: Mapped[str] = mapped_column(String(500))
    completed: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    completion_required: Mapped[int | None]


class WebsiteAlertVote(Base):
    """One vote per account and proposal; the audit preserves its history."""

    __tablename__ = "website_alert_votes"
    __table_args__ = (Index("ix_website_alert_votes_reviewer", "workspace_id", "reviewer_id"),)

    workspace_id: Mapped[UUID] = mapped_column(ForeignKey("company_workspaces.id"), primary_key=True)
    proposal_id: Mapped[UUID] = mapped_column(primary_key=True)
    reviewer_id: Mapped[UUID] = mapped_column(primary_key=True)
    revoked: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))


class WebsiteReviewAudit(Base):
    """Append-only evidence of policy changes, review actions, and notes."""

    __tablename__ = "website_review_audit"
    __table_args__ = (Index("ix_website_review_audit_alert", "workspace_id", "alert_id", "id"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    workspace_id: Mapped[UUID] = mapped_column(ForeignKey("company_workspaces.id"))
    alert_id: Mapped[UUID | None]
    actor_id: Mapped[UUID]
    kind: Mapped[str] = mapped_column(String(24))
    detail: Mapped[dict] = mapped_column(JSON)


class WebsiteNoticeRecipient(Base):
    """An explicitly configured account for the controlled local inbox."""

    __tablename__ = "website_notice_recipients"
    __table_args__ = (
        ForeignKeyConstraint(
            ["workspace_id", "user_id"], ["workspace_members.workspace_id", "workspace_members.user_id"],
            name="fk_website_notice_recipient_member",
        ),
    )

    workspace_id: Mapped[UUID] = mapped_column(primary_key=True)
    user_id: Mapped[UUID] = mapped_column(primary_key=True)


class WebsiteNotice(Base):
    """A durable logical message; delivered rows form the test inbox."""

    __tablename__ = "website_notices"
    __table_args__ = (
        ForeignKeyConstraint(
            ["workspace_id", "alert_id"], ["website_alert_groups.workspace_id", "website_alert_groups.id"],
            name="fk_website_notice_alert",
        ),
        CheckConstraint("state IN ('pending', 'delivered', 'failed', 'cancelled')", name="ck_website_notice_state"),
        Index("ix_website_notices_queue", "workspace_id", "state", "created_at"),
    )

    workspace_id: Mapped[UUID] = mapped_column(primary_key=True)
    alert_id: Mapped[UUID] = mapped_column(primary_key=True)
    recipient_id: Mapped[UUID] = mapped_column(primary_key=True)
    state: Mapped[str] = mapped_column(String(12), server_default=text("'pending'"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class WebsiteCase(Base):
    """One analyst-opened case and reviewed report for a scoped website alert."""

    __tablename__ = "website_cases"
    __table_args__ = (
        ForeignKeyConstraint(
            ["workspace_id", "alert_id"], ["website_alert_groups.workspace_id", "website_alert_groups.id"],
            name="fk_website_case_alert",
        ),
        CheckConstraint("template IN ('sign_in', 'other')", name="ck_website_case_template"),
    )

    workspace_id: Mapped[UUID] = mapped_column(primary_key=True)
    alert_id: Mapped[UUID] = mapped_column(primary_key=True)
    id: Mapped[UUID] = mapped_column(unique=True, default=uuid4)
    template: Mapped[str] = mapped_column(String(16))
    facts: Mapped[dict] = mapped_column(JSON)
    opened_by: Mapped[UUID]
    reviewed_by: Mapped[UUID | None]
    closed_by: Mapped[UUID | None]
    evidence_approved_by: Mapped[UUID | None]
    verdict: Mapped[str | None] = mapped_column(String(24))
    impact: Mapped[str | None] = mapped_column(String(24))
    action: Mapped[str | None] = mapped_column(String(500))
