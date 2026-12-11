"""Local-only inbox and delivery status; no external messaging capability."""

from collections.abc import Callable
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.local_auth import ORIGIN
from backend.models import WebsiteNotice
from backend.request_limits import JSONRequestRoute
from backend.website_notices import (
    MAX_RECIPIENTS,
    TestInbox,
    configure,
    configured_recipients,
    process_notices,
)
from backend.website_review import workspace_context
from backend.workspace_permissions import can_manage_members
from backend.workspace_routes import Database, member_or_not_found


class Recipients(BaseModel):
    model_config = ConfigDict(extra="forbid")

    accounts: list[UUID] = Field(max_length=MAX_RECIPIENTS)


class InboxMessage(BaseModel):
    title: str = "A high-severity website alert needs review"
    href: str


class DeliveryStatus(BaseModel):
    alert_id: UUID
    recipient_id: UUID
    state: Literal["pending", "delivered", "failed", "cancelled"]


def _admin(db: Session, workspace_id: UUID, account: UUID, request: Request | None = None) -> None:
    if request is not None and request.headers.getlist("origin") != [ORIGIN]:
        raise HTTPException(status_code=403, detail="Origin is not allowed.")
    try:
        context = workspace_context(db, workspace_id, account, write=request is not None)
    except LookupError as error:
        raise HTTPException(status_code=404, detail="Workspace not found.") from error
    if not can_manage_members(context.member, workspace_id):
        raise HTTPException(status_code=403, detail="Workspace administrator permission required.")


def _workspace_notices(workspace_id: UUID):
    return select(WebsiteNotice).where(WebsiteNotice.workspace_id == workspace_id)


def _links(db: Session, workspace_id: UUID, account: UUID) -> list[InboxMessage]:
    query = _workspace_notices(workspace_id).where(
        WebsiteNotice.recipient_id == account, WebsiteNotice.state == "delivered",
    ).order_by(WebsiteNotice.created_at.desc(), WebsiteNotice.alert_id).limit(50)
    return [InboxMessage(href=f"/workspace.html?id={workspace_id}&alert={notice.alert_id}") for notice in db.scalars(query)]


def website_notice_router(resolve_verified_account: Callable[..., UUID], test_inbox: TestInbox) -> APIRouter:
    router = APIRouter(prefix="/workspaces/{workspace_id}/website-source/notices", route_class=JSONRequestRoute)
    Account = Annotated[UUID, Depends(resolve_verified_account)]

    @router.get("/inbox")
    def inbox(workspace_id: UUID, account: Account, db: Database, response: Response) -> list[InboxMessage]:
        member_or_not_found(db, workspace_id, account)
        response.headers["Cache-Control"] = "no-store"
        return _links(db, workspace_id, account)

    @router.get("/recipients")
    def recipients(workspace_id: UUID, account: Account, db: Database, response: Response) -> Recipients:
        _admin(db, workspace_id, account)
        response.headers["Cache-Control"] = "no-store"
        return Recipients(accounts=configured_recipients(db, workspace_id))

    @router.put("/recipients")
    def set_recipients(
        workspace_id: UUID, body: Recipients, account: Account, request: Request, db: Database, response: Response,
    ) -> Recipients:
        _admin(db, workspace_id, account, request)
        try:
            configure(db, workspace_id, body.accounts)
            db.commit()
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        response.headers["Cache-Control"] = "no-store"
        return body

    @router.get("/deliveries")
    def deliveries(workspace_id: UUID, account: Account, db: Database, response: Response) -> list[DeliveryStatus]:
        _admin(db, workspace_id, account)
        response.headers["Cache-Control"] = "no-store"
        query = _workspace_notices(workspace_id).order_by(WebsiteNotice.created_at.desc(), WebsiteNotice.alert_id).limit(50)
        return [DeliveryStatus.model_validate(row, from_attributes=True) for row in db.scalars(query)]

    @router.post("/retry")
    def retry(workspace_id: UUID, account: Account, db: Database, request: Request, response: Response) -> dict:
        _admin(db, workspace_id, account, request)
        process_notices(db, workspace_id, test_inbox, retry=True)
        db.commit()
        response.headers["Cache-Control"] = "no-store"
        return {"checked": True}

    return router
