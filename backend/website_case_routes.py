"""Serve a single workspace-scoped case and report for each website alert."""

from collections.abc import Callable
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, StringConstraints
from sqlalchemy.orm import Session

from backend.local_auth import ORIGIN
from backend.models import WebsiteAlertGroup, WebsiteCase
from backend.request_limits import JSONRequestRoute
from backend.website_cases import (
    CaseReport,
    attach_redacted,
    case_report,
    close_case,
    confirm_report,
    load_case,
    open_case,
    require_case,
    require_case_editor,
)
from backend.website_review import ReviewContext, high_alert, workspace_context
from backend.workspace_routes import Database

Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)]


class CaseInput(BaseModel):
    model_config = ConfigDict(extra="forbid")


class OpenCase(CaseInput):
    template: Literal["sign_in", "other"]


class ApproveEvidence(CaseInput):
    approved: Literal[True]


class ConfirmReport(CaseInput):
    confirmed: Literal[True]
    verdict: Literal["confirmed_attack", "false_positive", "inconclusive"]
    impact: Literal["confirmed", "none_observed", "unknown"]
    action: Text


class CaseState(BaseModel):
    report: CaseReport | None


def _context(
    db: Session, workspace_id: UUID, user_id: UUID, alert_id: UUID, request: Request | None = None,
) -> tuple[ReviewContext, WebsiteAlertGroup]:
    if request is not None and request.headers.getlist("origin") != [ORIGIN]:
        raise HTTPException(status_code=403, detail="Origin is not allowed.")
    try:
        context = workspace_context(db, workspace_id, user_id, write=request is not None)
        require_case_editor(context)
        return context, high_alert(db, workspace_id, alert_id)
    except PermissionError as error:
        raise HTTPException(status_code=403, detail=str(error)) from error
    except LookupError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error


def _with_case(
    db: Session, group: WebsiteAlertGroup, response: Response, change: Callable[[WebsiteCase], None],
) -> CaseReport:
    try:
        row = require_case(db, group)
        change(row)
        result = case_report(row)
        db.commit()
    except LookupError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error
    response.headers["Cache-Control"] = "no-store"
    return result


def website_case_router(resolve_verified_account: Callable[..., UUID]) -> APIRouter:
    router = APIRouter(prefix="/workspaces/{workspace_id}/website-source/alerts/{alert_id}/case",
                       route_class=JSONRequestRoute)
    Account = Annotated[UUID, Depends(resolve_verified_account)]

    @router.get("")
    def state(workspace_id: UUID, alert_id: UUID, account: Account, db: Database, response: Response) -> CaseState:
        _, group = _context(db, workspace_id, account, alert_id)
        row = load_case(db, group)
        response.headers["Cache-Control"] = "no-store"
        return CaseState(report=case_report(row) if row is not None else None)

    @router.post("")
    def create(
        workspace_id: UUID, alert_id: UUID, body: OpenCase,
        account: Account, request: Request, db: Database, response: Response,
    ) -> CaseReport:
        context, group = _context(db, workspace_id, account, alert_id, request)
        try:
            row = open_case(db, context, group, body.template)
            result = case_report(row)
            db.commit()
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        response.headers["Cache-Control"] = "no-store"
        return result

    @router.post("/evidence")
    def evidence(
        workspace_id: UUID, alert_id: UUID, body: ApproveEvidence,
        account: Account, request: Request, db: Database, response: Response,
    ) -> CaseReport:
        context, group = _context(db, workspace_id, account, alert_id, request)
        return _with_case(db, group, response, lambda row: attach_redacted(db, context, row))

    @router.post("/confirm")
    def confirm(
        workspace_id: UUID, alert_id: UUID, body: ConfirmReport,
        account: Account, request: Request, db: Database, response: Response,
    ) -> CaseReport:
        context, group = _context(db, workspace_id, account, alert_id, request)
        return _with_case(db, group, response, lambda row: confirm_report(
            db, context, row, body.verdict, body.impact, body.action,
        ))

    @router.post("/close")
    def close(
        workspace_id: UUID, alert_id: UUID, account: Account, request: Request, db: Database, response: Response,
    ) -> CaseReport:
        context, group = _context(db, workspace_id, account, alert_id, request)
        return _with_case(db, group, response, lambda row: close_case(db, context, row))

    return router
