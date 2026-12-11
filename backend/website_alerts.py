"""Create reviewable rule groups from the sanitized website feed."""

from collections import defaultdict
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from pydantic import BaseModel
from sqlalchemy import case, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from backend.models import CompanyWorkspace, WebsiteAlertDisposition, WebsiteAlertGroup, WebsiteEvent
from backend.website_notices import queue_first_high

MIN_EVENTS = 3
PAGE_SIZE = 50
MAX_LATENESS = timedelta(minutes=15)
MAX_CLOCK_LEAD = timedelta(seconds=30)


class AlertSummary(BaseModel):
    id: UUID
    bucket_start: datetime
    outcome: str
    event_count: int
    severity: str = "high"
    disposition: str | None = None


class AlertList(BaseModel):
    alerts: list[AlertSummary]


class EvidenceEvent(BaseModel):
    event_id: UUID
    occurred_at: datetime
    method: str
    route: str
    status: int
    outcome: str | None


class AlertReview(BaseModel):
    alert: AlertSummary
    reason: str
    evidence_gap: str
    suggested_action: str
    events: list[EvidenceEvent]
    next_after: UUID | None


def _slot(row: WebsiteEvent, now: datetime) -> datetime | None:
    if (row.route != "sign_in" or row.method != "POST" or
            row.outcome not in {"invalid_credentials", "account_locked"} or not 400 <= row.status < 500):
        return None
    if not now - MAX_LATENESS <= row.occurred_at <= now + MAX_CLOCK_LEAD:
        return None
    occurred = row.occurred_at.astimezone(UTC)
    return occurred.replace(minute=occurred.minute // 5 * 5, second=0, microsecond=0)


def _upsert_bucket(
    db: Session, workspace_id: UUID, start: datetime, outcome: str, count: int, *, notify: bool,
) -> UUID:
    policy = select(CompanyWorkspace.reviewer_minimum).where(CompanyWorkspace.id == workspace_id).scalar_subquery()
    initial = insert(WebsiteAlertGroup).values(
        workspace_id=workspace_id, id=uuid4(), bucket_start=start, outcome=outcome, event_count=count, reviewer_floor=policy,
    )
    query = initial.on_conflict_do_update(
        constraint="uq_website_alert_rule_bucket",
        set_={
            "event_count": WebsiteAlertGroup.event_count + initial.excluded.event_count,
            "reviewer_floor": case(
                (WebsiteAlertGroup.event_count < MIN_EVENTS, initial.excluded.reviewer_floor),
                else_=WebsiteAlertGroup.reviewer_floor,
            ),
        },
    ).returning(WebsiteAlertGroup.id, WebsiteAlertGroup.event_count)
    group_id, total_events = db.execute(query).one()
    if notify and total_events - count < MIN_EVENTS <= total_events:
        queue_first_high(db, workspace_id, group_id)
    return group_id


def link_new_evidence(
    db: Session, workspace_id: UUID, rows: list[WebsiteEvent], now: datetime, *, notify: bool,
) -> None:
    buckets: dict[tuple[datetime, str], list[WebsiteEvent]] = defaultdict(list)
    for row in rows:
        slot = _slot(row, now)
        if slot is not None and row.outcome is not None:
            buckets[slot, row.outcome].append(row)
    for (start, outcome), matching in buckets.items():
        group_id = _upsert_bucket(db, workspace_id, start, outcome, len(matching), notify=notify)
        for row in matching:
            row.alert_group_id = group_id


def _summary(group: WebsiteAlertGroup, completed_action: str | None = None) -> AlertSummary:
    return AlertSummary(
        id=group.id, bucket_start=group.bucket_start, outcome=group.outcome,
        event_count=group.event_count, severity="medium" if completed_action == "downgrade" else "high",
        disposition=completed_action,
    )


def list_alerts(db: Session, workspace_id: UUID) -> AlertList:
    query = select(WebsiteAlertGroup, WebsiteAlertDisposition.action).outerjoin(
        WebsiteAlertDisposition,
        (WebsiteAlertDisposition.workspace_id == WebsiteAlertGroup.workspace_id) &
        (WebsiteAlertDisposition.alert_id == WebsiteAlertGroup.id) & WebsiteAlertDisposition.completed.is_(True),
    ).where(
        WebsiteAlertGroup.workspace_id == workspace_id,
        WebsiteAlertGroup.event_count >= MIN_EVENTS,
    ).order_by(WebsiteAlertGroup.bucket_start.desc(), WebsiteAlertGroup.id).limit(PAGE_SIZE)
    return AlertList(alerts=[_summary(group, action) for group, action in db.execute(query)])


def _evidence_page(db: Session, workspace_id: UUID, group_id: UUID, after: UUID | None) -> list[WebsiteEvent]:
    query = select(WebsiteEvent).where(
        WebsiteEvent.workspace_id == workspace_id, WebsiteEvent.alert_group_id == group_id,
    )
    if after is not None:
        query = query.where(WebsiteEvent.event_id > after)
    return list(db.scalars(query.order_by(WebsiteEvent.event_id).limit(PAGE_SIZE + 1)))


def read_alert(
    db: Session, workspace_id: UUID, alert_id: UUID, after: UUID | None,
) -> AlertReview | None:
    group = db.get(WebsiteAlertGroup, (workspace_id, alert_id))
    if group is None or group.event_count < MIN_EVENTS:
        return None
    rows = _evidence_page(db, workspace_id, alert_id, after)
    disposition = db.get(WebsiteAlertDisposition, (workspace_id, alert_id))
    action = disposition.action if disposition is not None and disposition.completed else None
    return AlertReview(
        alert=_summary(group, action),
        reason="The website reported repeated sign-in failures with the same outcome in a five-minute window.",
        evidence_gap="Insufficient evidence to identify an actor or confirm an attack or account compromise.",
        suggested_action="Check the site's authentication logs and known service issues before deciding whether to open a case.",
        events=[EvidenceEvent.model_validate(row, from_attributes=True) for row in rows[:PAGE_SIZE]],
        next_after=rows[PAGE_SIZE - 1].event_id if len(rows) > PAGE_SIZE else None,
    )
