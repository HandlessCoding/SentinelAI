"""Analyst-owned case reports; case closure cannot mutate alert disposition."""

from datetime import timedelta
from uuid import UUID

from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.models import WebsiteAlertDisposition, WebsiteAlertGroup, WebsiteCase, WebsiteReviewAudit
from backend.website_review import ReviewContext
from backend.workspace_permissions import Role


class CaseFacts(BaseModel):
    site: str
    window_start: str
    window_end: str
    reported_events: int


class CaseReport(BaseModel):
    id: UUID
    template: str
    status: str
    facts: CaseFacts
    alert_href: str
    verdict: str | None
    impact: str | None
    action: str | None
    redacted_preview: str
    evidence_attached: bool


def can_manage_case(context: ReviewContext) -> bool:
    return context.member.role in {Role.ADMIN, Role.ANALYST}


def require_case_editor(context: ReviewContext) -> None:
    if not can_manage_case(context):
        raise PermissionError("Analyst or administrator permission required.")


def load_case(db: Session, group: WebsiteAlertGroup) -> WebsiteCase | None:
    return db.get(WebsiteCase, (group.workspace_id, group.id))


def require_case(db: Session, group: WebsiteAlertGroup) -> WebsiteCase:
    row = load_case(db, group)
    if row is None:
        raise LookupError("Website case not found.")
    return row


def _audit(db: Session, context: ReviewContext, row: WebsiteCase, kind: str) -> None:
    db.add(WebsiteReviewAudit(
        workspace_id=row.workspace_id, alert_id=row.alert_id, actor_id=context.member.user_id,
        kind=kind, detail={"case_id": str(row.id)},
    ))


def open_case(db: Session, context: ReviewContext, group: WebsiteAlertGroup, template: str) -> WebsiteCase:
    require_case_editor(context)
    row = load_case(db, group)
    if row is not None:
        if row.template != template:
            raise ValueError("This alert already has a case with a different template.")
        return row
    facts = CaseFacts(
        site=f"{context.company.name} test website", window_start=group.bucket_start.isoformat(),
        window_end=(group.bucket_start + timedelta(minutes=5)).isoformat(), reported_events=group.event_count,
    )
    row = WebsiteCase(
        workspace_id=group.workspace_id, alert_id=group.id, template=template,
        opened_by=context.member.user_id, facts=facts.model_dump(),
    )
    db.add(row)
    db.flush()
    _audit(db, context, row, "case_opened")
    return row


def attach_redacted(db: Session, context: ReviewContext, row: WebsiteCase) -> None:
    if row.reviewed_by is not None or row.closed_by is not None:
        raise ValueError("Attach evidence before confirming the report.")
    if row.evidence_approved_by is None:
        row.evidence_approved_by = context.member.user_id
        _audit(db, context, row, "case_evidence_approved")


def confirm_report(
    db: Session, context: ReviewContext, row: WebsiteCase, verdict: str, impact: str, action: str,
) -> None:
    if row.reviewed_by is not None:
        if (verdict, impact, action) != (row.verdict, row.impact, row.action):
            raise ValueError("This report has already been confirmed.")
        return
    row.verdict, row.impact, row.action = verdict, impact, action
    row.reviewed_by = context.member.user_id
    _audit(db, context, row, "case_report_confirmed")


def close_case(db: Session, context: ReviewContext, row: WebsiteCase) -> None:
    if row.closed_by is not None:
        return
    if row.reviewed_by is None:
        raise ValueError("Confirm the report before closing the case.")
    disposition = db.get(WebsiteAlertDisposition, (row.workspace_id, row.alert_id))
    if disposition is None or not disposition.completed or disposition.action not in {"close", "dismiss"}:
        raise ValueError("Close or dismiss the linked alert through its reviewer approval workflow first.")
    row.closed_by = context.member.user_id
    _audit(db, context, row, "case_closed")


def case_report(row: WebsiteCase) -> CaseReport:
    facts = CaseFacts.model_validate(row.facts)
    status = "draft" if row.reviewed_by is None else "reviewed"
    return CaseReport(
        id=row.id, template=row.template, facts=facts, status="closed" if row.closed_by else status,
        alert_href=f"/workspace.html?id={row.workspace_id}&alert={row.alert_id}",
        verdict=row.verdict, impact=row.impact, action=row.action,
        redacted_preview=f"{facts.reported_events} related website events in one five-minute window.",
        evidence_attached=row.evidence_approved_by is not None,
    )
