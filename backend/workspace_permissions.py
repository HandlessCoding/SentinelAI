"""Deny-by-default role policy for one authenticated workspace membership."""

from dataclasses import dataclass, replace
from enum import StrEnum
from uuid import UUID


class Role(StrEnum):
    ADMIN = "admin"
    ANALYST = "analyst"
    TRAINEE = "trainee"


@dataclass(frozen=True, slots=True)
class Membership:
    """A role loaded from trusted storage, never supplied by the request."""

    workspace_id: UUID
    user_id: UUID
    role: Role
    high_alert_reviewer: bool = False


def can_view_workspace(membership: Membership | None, workspace_id: UUID) -> bool:
    return membership is not None and membership.workspace_id == workspace_id


def can_manage_members(membership: Membership | None, workspace_id: UUID) -> bool:
    return membership is not None and can_view_workspace(membership, workspace_id) and membership.role is Role.ADMIN


def can_approve_high_alert(membership: Membership | None, workspace_id: UUID) -> bool:
    return (
        membership is not None
        and can_view_workspace(membership, workspace_id)
        and membership.role in {Role.ADMIN, Role.ANALYST}
        and membership.high_alert_reviewer
    )


def updated_membership(
    actor: Membership | None,
    target: Membership,
    role: Role,
    *,
    high_alert_reviewer: bool = False,
) -> Membership:
    """Validate a role change; the caller persists it with audit and concurrency controls."""
    if not can_manage_members(actor, target.workspace_id):
        raise PermissionError("Workspace administrator permission required.")
    if role is Role.TRAINEE and high_alert_reviewer:
        raise ValueError("Trainees cannot approve high alerts.")
    return replace(target, role=role, high_alert_reviewer=high_alert_reviewer)
