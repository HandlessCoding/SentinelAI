"""Transactional role changes scoped to authenticated workspace members."""

from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from backend.models import (
    CompanyWorkspace,
    WebsiteAlertDisposition,
    WebsiteAlertVote,
    WorkspaceMember,
    WorkspaceRoleChange,
)
from backend.workspace_permissions import Membership, Role, can_manage_members, updated_membership


def load_membership(db: Session, workspace_id: UUID, authenticated_user_id: UUID) -> Membership | None:
    row = db.get(WorkspaceMember, (workspace_id, authenticated_user_id), populate_existing=True)
    if row is None:
        return None
    return Membership(row.workspace_id, row.user_id, Role(row.role), row.high_alert_reviewer)


def change_role(
    db: Session,
    workspace_id: UUID,
    authenticated_user_id: UUID,
    target_user_id: UUID,
    role: Role,
    *,
    high_alert_reviewer: bool = False,
) -> Membership:
    """Lock the workspace before reauthorizing and staging the change and audit record."""
    # All membership mutation paths must take this lock before reading roles.
    db.scalar(select(CompanyWorkspace.id).where(CompanyWorkspace.id == workspace_id).with_for_update())
    actor = load_membership(db, workspace_id, authenticated_user_id)
    if not can_manage_members(actor, workspace_id):
        raise PermissionError("Workspace administrator permission required.")
    current = load_membership(db, workspace_id, target_user_id)
    if current is None:
        raise LookupError("Workspace member not found.")
    updated = updated_membership(actor, current, role, high_alert_reviewer=high_alert_reviewer)
    if current == updated:
        return current
    if current.role is Role.ADMIN and role is not Role.ADMIN:
        other = db.scalar(
            select(WorkspaceMember.user_id)
            .where(
                WorkspaceMember.workspace_id == workspace_id,
                WorkspaceMember.user_id != target_user_id,
                WorkspaceMember.role == Role.ADMIN,
            )
            .limit(1)
        )
        if other is None:
            raise ValueError("A workspace must retain an administrator.")
    row = db.get(WorkspaceMember, (workspace_id, target_user_id))
    if row is None:
        raise LookupError("Workspace member not found.")
    row.role = updated.role.value
    row.high_alert_reviewer = updated.high_alert_reviewer
    if current.high_alert_reviewer and not updated.high_alert_reviewer:
        _invalidate_pending_votes(db, workspace_id, target_user_id)
    db.add(WorkspaceRoleChange(
        workspace_id=workspace_id,
        actor_id=authenticated_user_id,
        target_id=target_user_id,
        before_role=current.role.value,
        after_role=updated.role.value,
        before_reviewer=current.high_alert_reviewer,
        after_reviewer=updated.high_alert_reviewer,
    ))
    return updated


def _invalidate_pending_votes(db: Session, workspace_id: UUID, user_id: UUID) -> None:
    pending = select(WebsiteAlertDisposition.proposal_id).where(
        WebsiteAlertDisposition.workspace_id == workspace_id, WebsiteAlertDisposition.completed.is_(False),
    )
    db.execute(update(WebsiteAlertVote).where(
        WebsiteAlertVote.workspace_id == workspace_id, WebsiteAlertVote.reviewer_id == user_id,
        WebsiteAlertVote.proposal_id.in_(pending),
    ).values(revoked=True))
