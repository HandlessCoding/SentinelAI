"""Idempotent first-high notices and a database-backed local test inbox."""

from collections.abc import Callable
from uuid import UUID

from sqlalchemy import and_, delete, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from backend.models import CompanyWorkspace, WebsiteNotice, WebsiteNoticeRecipient, WorkspaceMember
from backend.workspace_memberships import load_membership
from backend.workspace_permissions import can_approve_high_alert

TestInbox = Callable[[UUID], bool]
MAX_RECIPIENTS = 20
DELIVERY_LIMIT = 50


def configured_recipients(db: Session, workspace_id: UUID) -> list[UUID]:
    query = select(WebsiteNoticeRecipient.user_id).join(WorkspaceMember, and_(
        WorkspaceMember.workspace_id == WebsiteNoticeRecipient.workspace_id,
        WorkspaceMember.user_id == WebsiteNoticeRecipient.user_id,
    )).where(
        WebsiteNoticeRecipient.workspace_id == workspace_id,
        WorkspaceMember.high_alert_reviewer.is_(True),
        WorkspaceMember.role.in_(["admin", "analyst"]),
    ).order_by(WebsiteNoticeRecipient.user_id).limit(MAX_RECIPIENTS)
    return list(db.scalars(query))


def configure(db: Session, workspace_id: UUID, accounts: list[UUID]) -> None:
    distinct = set(accounts)
    if len(distinct) != len(accounts):
        raise ValueError("Choose distinct recipients.")
    for account in accounts:
        if not can_approve_high_alert(load_membership(db, workspace_id, account), workspace_id):
            raise ValueError("Recipients must be eligible high-alert reviewers in this workspace.")
    db.execute(delete(WebsiteNoticeRecipient).where(WebsiteNoticeRecipient.workspace_id == workspace_id))
    db.add_all([WebsiteNoticeRecipient(workspace_id=workspace_id, user_id=account) for account in accounts])


def queue_first_high(db: Session, workspace_id: UUID, alert_id: UUID) -> None:
    rows = [dict(workspace_id=workspace_id, alert_id=alert_id, recipient_id=account)
            for account in configured_recipients(db, workspace_id)]
    if rows:
        db.execute(insert(WebsiteNotice).values(rows).on_conflict_do_nothing())


def process_notices(db: Session, workspace_id: UUID, inbox: TestInbox, *, retry: bool = False) -> None:
    # The same lock protects recipient changes and reviewer revocation.
    db.get(CompanyWorkspace, workspace_id, with_for_update=True)
    accounts = set(configured_recipients(db, workspace_id))
    states = ("pending", "failed") if retry else ("pending",)
    queue = select(WebsiteNotice).where(WebsiteNotice.workspace_id == workspace_id, WebsiteNotice.state.in_(states))
    for row in db.scalars(queue.order_by(WebsiteNotice.created_at, WebsiteNotice.alert_id,
                                         WebsiteNotice.recipient_id).limit(DELIVERY_LIMIT)):
        if row.recipient_id not in accounts:
            row.state = "cancelled"
        else:
            row.state = "delivered" if inbox(row.recipient_id) else "failed"
