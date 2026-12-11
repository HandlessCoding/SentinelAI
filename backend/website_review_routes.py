"""Scoped high-alert review routes for the existing company profile."""

from collections.abc import Callable
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from sqlalchemy.orm import Session

from backend.local_auth import ORIGIN
from backend.models import WebsiteAlertGroup
from backend.request_limits import JSONRequestRoute
from backend.website_review import (
    ReviewContext,
    add_note,
    approve,
    change_minimum,
    high_alert,
    propose,
    recent_notes,
    review_state,
    workspace_context,
)
from backend.workspace_routes import Database

Action = Literal["close", "dismiss", "downgrade"]
ReviewText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)]


class ReviewInput(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Policy(ReviewInput):
    minimum: int = Field(strict=True, ge=1, le=10)


class Proposal(ReviewInput):
    action: Action
    reason: ReviewText


class Approval(ReviewInput):
    proposal_id: UUID


class Note(ReviewInput):
    text: ReviewText


class SavedNote(BaseModel):
    id: int
    text: str


class ReviewState(BaseModel):
    proposal_id: UUID | None
    action: Action | None
    reason: str | None
    completed: bool
    required: int
    approvals: int
    can_approve: bool
    notes: list[SavedNote]


def _context(db: Session, company: UUID, account: UUID, request: Request | None = None) -> ReviewContext:
    if request is not None and request.headers.getlist("origin") != [ORIGIN]:
        raise HTTPException(status_code=403, detail="Origin is not allowed.")
    try:
        return workspace_context(db, company, account, write=request is not None)
    except LookupError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error


def _alert(db: Session, workspace_id: UUID, alert_id: UUID) -> WebsiteAlertGroup:
    try:
        return high_alert(db, workspace_id, alert_id)
    except LookupError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error


def _save(db, operation, *arguments):
    try:
        operation(db, *arguments)
        db.flush()
    except PermissionError as error:
        raise HTTPException(status_code=403, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


def _representation(db: Session, context: ReviewContext, alert: WebsiteAlertGroup) -> ReviewState:
    return ReviewState.model_validate({**review_state(db, context, alert), "notes": recent_notes(db, alert)})


def website_review_router(resolve_verified_account: Callable[..., UUID]) -> APIRouter:
    router = APIRouter(prefix="/workspaces/{workspace_id}/website-source", route_class=JSONRequestRoute)
    Account = Annotated[UUID, Depends(resolve_verified_account)]

    @router.get("/review-policy")
    def policy(workspace_id: UUID, account: Account, db: Database, response: Response) -> Policy:
        response.headers["Cache-Control"] = "no-store"
        return Policy(minimum=_context(db, workspace_id, account).company.reviewer_minimum)

    @router.patch("/review-policy")
    def patch_policy(
        workspace_id: UUID, body: Policy, account: Account, request: Request, db: Database, response: Response,
    ) -> Policy:
        context = _context(db, workspace_id, account, request)
        _save(db, change_minimum, context, body.minimum)
        db.commit()
        response.headers["Cache-Control"] = "no-store"
        return body

    @router.get("/alerts/{alert_id}/review")
    def review(workspace_id: UUID, alert_id: UUID, account: Account, db: Database, response: Response) -> ReviewState:
        response.headers["Cache-Control"] = "no-store"
        context = _context(db, workspace_id, account)
        return _representation(db, context, _alert(db, workspace_id, alert_id))

    @router.post("/alerts/{alert_id}/review/proposal")
    def submit(
        workspace_id: UUID, alert_id: UUID, body: Proposal,
        account: Account, request: Request, db: Database, response: Response,
    ) -> ReviewState:
        context = _context(db, workspace_id, account, request)
        alert = _alert(db, workspace_id, alert_id)
        _save(db, propose, context, alert, body.action, body.reason)
        result = _representation(db, context, alert)
        db.commit()
        response.headers["Cache-Control"] = "no-store"
        return result

    @router.post("/alerts/{alert_id}/review/approval")
    def vote(
        workspace_id: UUID, alert_id: UUID, body: Approval,
        account: Account, request: Request, db: Database, response: Response,
    ) -> ReviewState:
        context = _context(db, workspace_id, account, request)
        alert = _alert(db, workspace_id, alert_id)
        _save(db, approve, context, alert, body.proposal_id)
        result = _representation(db, context, alert)
        db.commit()
        response.headers["Cache-Control"] = "no-store"
        return result

    @router.post("/alerts/{alert_id}/review/notes", status_code=204)
    def note(workspace_id: UUID, alert_id: UUID, body: Note, account: Account, request: Request, db: Database) -> Response:
        context = _context(db, workspace_id, account, request)
        add_note(db, context, _alert(db, workspace_id, alert_id), body.text)
        db.commit()
        return Response(status_code=204, headers={"Cache-Control": "no-store"})

    return router
