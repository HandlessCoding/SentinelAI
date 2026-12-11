"""Opt-in company endpoints for a trusted account resolver."""

from collections.abc import Callable
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.database import get_session
from backend.local_auth import ORIGIN
from backend.models import CompanyWorkspace, WorkspaceMember
from backend.request_limits import JSONRequestRoute
from backend.workspace_memberships import change_role, load_membership
from backend.workspace_permissions import Membership, Role, can_approve_high_alert, can_manage_members

Database = Annotated[Session, Depends(get_session)]
PageLimit = Annotated[int, Query(ge=1, le=100)]


class MemberInfo(BaseModel):
    user_id: UUID
    role: Role
    high_alert_reviewer: bool


class WorkspaceInfo(MemberInfo):
    workspace_id: UUID
    name: str


class MemberPage(BaseModel):
    members: list[MemberInfo]
    next_after: UUID | None


class RoleAssignment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Role
    high_alert_reviewer: bool = False


def member_or_not_found(db: Session, workspace_id: UUID, account_id: UUID) -> Membership:
    member = load_membership(db, workspace_id, account_id)
    if member is None:
        raise HTTPException(status_code=404, detail="Workspace not found.")
    return member


def list_member_page(db: Session, workspace_id: UUID, after: UUID | None, limit: int) -> MemberPage:
    query = select(WorkspaceMember).where(WorkspaceMember.workspace_id == workspace_id)
    if after is not None:
        query = query.where(WorkspaceMember.user_id > after)
    rows = list(db.scalars(query.order_by(WorkspaceMember.user_id).limit(limit + 1)))
    return MemberPage(
        members=[
            MemberInfo(user_id=row.user_id, role=Role(row.role), high_alert_reviewer=row.high_alert_reviewer)
            for row in rows[:limit]
        ],
        next_after=rows[limit - 1].user_id if len(rows) > limit else None,
    )


def company_workspace_router(resolve_verified_account: Callable[..., UUID]) -> APIRouter:
    """Require a server-verified account; never mount with legacy single-user sign-in."""
    router = APIRouter(prefix="/workspaces", route_class=JSONRequestRoute)
    Account = Annotated[UUID, Depends(resolve_verified_account)]

    @router.get("/{workspace_id}")
    def workspace_info(workspace_id: UUID, account: Account, db: Database, response: Response) -> WorkspaceInfo:
        member = member_or_not_found(db, workspace_id, account)
        workspace = db.get(CompanyWorkspace, workspace_id)
        if workspace is None:
            raise HTTPException(status_code=404, detail="Workspace not found.")
        response.headers["Cache-Control"] = "no-store"
        return WorkspaceInfo(
            workspace_id=workspace.id,
            name=workspace.name,
            user_id=member.user_id,
            role=member.role,
            high_alert_reviewer=can_approve_high_alert(member, workspace_id),
        )

    @router.get("/{workspace_id}/members")
    def workspace_members(
        workspace_id: UUID, account: Account, db: Database, response: Response,
        limit: PageLimit = 50, after: UUID | None = None,
    ) -> MemberPage:
        member = member_or_not_found(db, workspace_id, account)
        if not can_manage_members(member, workspace_id):
            raise HTTPException(status_code=403, detail="Workspace administrator permission required.")
        response.headers["Cache-Control"] = "no-store"
        return list_member_page(db, workspace_id, after, limit)

    @router.patch("/{workspace_id}/members/{target_id}")
    def assign_role(
        workspace_id: UUID, target_id: UUID, assignment: RoleAssignment, account: Account,
        request: Request, db: Database, response: Response,
    ) -> MemberInfo:
        if request.headers.getlist("origin") != [ORIGIN]:
            raise HTTPException(status_code=403, detail="Origin is not allowed.")
        member_or_not_found(db, workspace_id, account)
        try:
            member = change_role(
                db, workspace_id, account, target_id, assignment.role,
                high_alert_reviewer=assignment.high_alert_reviewer,
            )
            db.commit()
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except LookupError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        response.headers["Cache-Control"] = "no-store"
        return MemberInfo(user_id=member.user_id, role=member.role, high_alert_reviewer=member.high_alert_reviewer)

    return router
