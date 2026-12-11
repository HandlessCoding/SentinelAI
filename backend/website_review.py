"""Serialize review policy and approval changes with current membership."""

from dataclasses import dataclass
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.models import (
    CompanyWorkspace,
    WebsiteAlertDisposition,
    WebsiteAlertGroup,
    WebsiteAlertVote,
    WebsiteReviewAudit,
    WorkspaceMember,
)
from backend.website_alerts import MIN_EVENTS
from backend.workspace_memberships import load_membership
from backend.workspace_permissions import Membership, can_approve_high_alert, can_manage_members


@dataclass(frozen=True)
class ReviewContext:
    company: CompanyWorkspace
    member: Membership


def workspace_context(db: Session, workspace_id: UUID, user_id: UUID, *, write: bool = False) -> ReviewContext:
    if load_membership(db, workspace_id, user_id) is None:
        raise LookupError("Workspace not found.")
    workspace = db.get(CompanyWorkspace, workspace_id, with_for_update=write, populate_existing=True)
    member = load_membership(db, workspace_id, user_id)
    if workspace is None or member is None:
        raise LookupError("Workspace not found.")
    return ReviewContext(workspace, member)


def _audit(db: Session, context: ReviewContext, kind: str, detail: dict, alert_id: UUID | None = None) -> None:
    db.add(WebsiteReviewAudit(
        workspace_id=context.company.id, alert_id=alert_id, actor_id=context.member.user_id,
        kind=kind, detail=detail,
    ))


def change_minimum(db: Session, context: ReviewContext, minimum: int) -> None:
    if not can_manage_members(context.member, context.company.id):
        raise PermissionError("Workspace administrator permission required.")
    previous = context.company.reviewer_minimum
    if previous != minimum:
        context.company.reviewer_minimum = minimum
        _audit(db, context, "policy_changed", {"from": previous, "to": minimum})


def high_alert(db: Session, workspace_id: UUID, alert_id: UUID) -> WebsiteAlertGroup:
    group = db.get(WebsiteAlertGroup, (workspace_id, alert_id))
    if group is None or group.event_count < MIN_EVENTS:
        raise LookupError("Alert not found.")
    return group


def _votes(db: Session, workspace_id: UUID, proposal: WebsiteAlertDisposition | None) -> int:
    if proposal is None:
        return 0
    statement = select(func.count()).select_from(WebsiteAlertVote).where(
        WebsiteAlertVote.workspace_id == workspace_id,
        WebsiteAlertVote.proposal_id == proposal.proposal_id,
        WebsiteAlertVote.revoked.is_(False),
    )
    if not proposal.completed:
        statement = statement.join(WorkspaceMember, (WorkspaceMember.workspace_id == workspace_id) &
                                   (WorkspaceMember.user_id == WebsiteAlertVote.reviewer_id)).where(
            WorkspaceMember.role.in_(["admin", "analyst"]), WorkspaceMember.high_alert_reviewer.is_(True),
        )
    return db.execute(statement).scalar_one()


def review_state(db: Session, context: ReviewContext, group: WebsiteAlertGroup) -> dict:
    proposal = db.get(WebsiteAlertDisposition, (group.workspace_id, group.id))
    return {
        "proposal_id": None if proposal is None else proposal.proposal_id,
        "action": None if proposal is None else proposal.action,
        "reason": None if proposal is None else proposal.reason,
        "completed": proposal is not None and proposal.completed,
        "required": (
            proposal.completion_required if proposal is not None and proposal.completion_required is not None
            else max(context.company.reviewer_minimum, group.reviewer_floor)
        ),
        "approvals": _votes(db, context.company.id, proposal),
        "can_approve": can_approve_high_alert(context.member, context.company.id),
    }


def propose(db: Session, context: ReviewContext, group: WebsiteAlertGroup, action: str, reason: str) -> None:
    proposal = db.get(WebsiteAlertDisposition, (group.workspace_id, group.id))
    if proposal is not None:
        if proposal.completed:
            raise ValueError("This alert already has a final disposition.")
        if (proposal.action, proposal.reason) == (action, reason):
            return
        if not can_approve_high_alert(context.member, context.company.id):
            raise PermissionError("Only authorized reviewers can replace a pending proposal.")
    proposal_id = uuid4()
    if proposal is None:
        db.add(WebsiteAlertDisposition(
            workspace_id=group.workspace_id, alert_id=group.id, proposal_id=proposal_id,
            action=action, reason=reason, completed=False,
        ))
    else:
        proposal.proposal_id, proposal.action, proposal.reason = proposal_id, action, reason
    _audit(db, context, "proposed", {"proposal_id": str(proposal_id), "action": action, "reason": reason}, group.id)


def approve(db: Session, context: ReviewContext, group: WebsiteAlertGroup, proposal_id: UUID) -> None:
    if not can_approve_high_alert(context.member, context.company.id):
        raise PermissionError("High-alert reviewer permission required.")
    proposal = db.get(WebsiteAlertDisposition, (group.workspace_id, group.id))
    if proposal is None or proposal.proposal_id != proposal_id:
        raise ValueError("The proposal changed. Review the current action before approving.")
    if proposal.completed:
        return
    key = (group.workspace_id, proposal_id, context.member.user_id)
    existing = db.get(WebsiteAlertVote, key)
    if existing is not None and not existing.revoked:
        return
    if existing is None:
        db.add(WebsiteAlertVote(workspace_id=key[0], proposal_id=key[1], reviewer_id=key[2], revoked=False))
    else:
        existing.revoked = False
    _audit(db, context, "approved", {"proposal_id": str(proposal_id)}, group.id)
    _complete_if_approved(db, context, group, proposal)


def _complete_if_approved(
    db: Session, context: ReviewContext, group: WebsiteAlertGroup, proposal: WebsiteAlertDisposition,
) -> None:
    required = max(context.company.reviewer_minimum, group.reviewer_floor)
    count = _votes(db, context.company.id, proposal)
    if count >= required:
        proposal.completed = True
        proposal.completion_required = required
        _audit(db, context, "completed", {
            "proposal_id": str(proposal.proposal_id), "action": proposal.action,
            "required": required, "approvals": count,
        }, group.id)


def add_note(db: Session, context: ReviewContext, group: WebsiteAlertGroup, note: str) -> None:
    _audit(db, context, "note", {"text": note}, group.id)


def recent_notes(db: Session, group: WebsiteAlertGroup) -> list[dict]:
    query = select(WebsiteReviewAudit).where(
        WebsiteReviewAudit.workspace_id == group.workspace_id, WebsiteReviewAudit.alert_id == group.id,
        WebsiteReviewAudit.kind == "note",
    ).order_by(WebsiteReviewAudit.id.desc()).limit(20)
    return [{"id": row.id, "text": row.detail["text"]} for row in db.scalars(query)]
