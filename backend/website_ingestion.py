"""Receive bounded, sanitized event batches from an authorized test website."""

import secrets
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.models import CompanyWorkspace, WebsiteEvent, WebsiteSource
from backend.website_alerts import link_new_evidence

STALE_AFTER = timedelta(minutes=5)


class WebsiteLogEvent(BaseModel):
    event_id: UUID
    occurred_at: AwareDatetime
    method: Literal["GET", "POST", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS"]
    route: Literal["home", "sign_in", "status", "other"]
    status: int = Field(ge=100, le=599, strict=True)
    outcome: Literal["invalid_credentials", "account_locked", "signed_in"] | None = None


class WebsiteLogBatch(BaseModel):
    events: list[WebsiteLogEvent] = Field(max_length=100)


class SourceInfo(BaseModel):
    state: Literal["healthy", "delayed", "disconnected"]
    last_heartbeat: datetime | None


class SourceReceipt(SourceInfo):
    token: str


class BatchReceipt(BaseModel):
    accepted: int
    duplicates: int


def source_state(source: WebsiteSource | None, now: datetime) -> SourceInfo:
    if source is None or source.revoked_at is not None:
        return SourceInfo(state="disconnected", last_heartbeat=None if source is None else source.last_heartbeat)
    if source.last_heartbeat is None or now - source.last_heartbeat >= STALE_AFTER:
        return SourceInfo(state="delayed", last_heartbeat=source.last_heartbeat)
    return SourceInfo(state="healthy", last_heartbeat=source.last_heartbeat)


def locked_source(db: Session, workspace_id: UUID) -> WebsiteSource | None:
    return db.scalar(select(WebsiteSource).where(WebsiteSource.workspace_id == workspace_id).with_for_update())


def issue_source_token(db: Session, workspace_id: UUID) -> SourceReceipt:
    source = locked_source(db, workspace_id)
    if source is not None and source.revoked_at is None:
        raise ValueError("A website feed is already connected.")
    token = secrets.token_urlsafe(32)
    digest = sha256(token.encode("ascii")).hexdigest()
    if source is None:
        db.add(WebsiteSource(workspace_id=workspace_id, token_digest=digest))
    else:
        source.token_digest = digest
        source.revoked_at = None
        source.last_heartbeat = None
    return SourceReceipt(state="delayed", last_heartbeat=None, token=token)


def lock_company(db: Session, workspace_id: UUID) -> None:
    db.scalar(select(CompanyWorkspace.id).where(CompanyWorkspace.id == workspace_id).with_for_update())


def authenticate_source(db: Session, workspace_id: UUID, authorization: list[str]) -> WebsiteSource:
    if len(authorization) != 1 or not authorization[0].startswith("Bearer "):
        raise PermissionError("Invalid website source credential.")
    token = authorization[0][7:]
    if len(token) != 43 or not token.isascii():
        raise PermissionError("Invalid website source credential.")
    source = locked_source(db, workspace_id)
    given = sha256(token.encode("ascii")).hexdigest()
    if source is None or source.revoked_at is not None or not secrets.compare_digest(source.token_digest, given):
        raise PermissionError("Invalid website source credential.")
    return source


def _same_event(stored: WebsiteEvent, incoming: WebsiteLogEvent) -> bool:
    return (
        stored.occurred_at == incoming.occurred_at
        and stored.method == incoming.method
        and stored.route == incoming.route
        and stored.status == incoming.status
        and stored.outcome == incoming.outcome
    )


def receive_batch(
    db: Session, source: WebsiteSource, events: list[WebsiteLogEvent], *, notify: bool = False,
) -> BatchReceipt:
    received_at = datetime.now(UTC)
    accepted: list[WebsiteEvent] = []
    known: dict[UUID, WebsiteEvent] = {}
    if events:
        query = select(WebsiteEvent).where(
            WebsiteEvent.workspace_id == source.workspace_id,
            WebsiteEvent.event_id.in_({event.event_id for event in events}),
        )
        known = {row.event_id: row for row in db.scalars(query)}
    for event in events:
        prior = known.get(event.event_id)
        if prior is not None:
            if not _same_event(prior, event):
                raise ValueError("An event ID was reused with different fields.")
            continue
        row = WebsiteEvent(workspace_id=source.workspace_id, **event.model_dump())
        accepted.append(row)
        known[event.event_id] = row
    link_new_evidence(db, source.workspace_id, accepted, received_at, notify=notify)
    db.add_all(accepted)
    source.last_heartbeat = received_at
    return BatchReceipt(accepted=len(accepted), duplicates=len(events) - len(accepted))
