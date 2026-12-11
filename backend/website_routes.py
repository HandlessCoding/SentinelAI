"""Company-scoped management and machine-to-machine website ingestion."""

import logging
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from backend.database import get_session
from backend.local_auth import ORIGIN
from backend.models import WebsiteSource
from backend.request_limits import JSONRequestRoute
from backend.website_alerts import AlertList, AlertReview, list_alerts, read_alert
from backend.website_ingestion import (
    BatchReceipt,
    SourceInfo,
    SourceReceipt,
    WebsiteLogBatch,
    authenticate_source,
    issue_source_token,
    lock_company,
    locked_source,
    receive_batch,
    source_state,
)
from backend.website_notices import TestInbox, process_notices
from backend.workspace_permissions import can_manage_members
from backend.workspace_routes import member_or_not_found

Database = Annotated[Session, Depends(get_session)]
logger = logging.getLogger(__name__)


def require_source_admin(request: Request, db: Session, workspace_id: UUID, account_id: UUID) -> None:
    if request.headers.getlist("origin") != [ORIGIN]:
        raise HTTPException(status_code=403, detail="Origin is not allowed.")
    member_or_not_found(db, workspace_id, account_id)
    lock_company(db, workspace_id)
    member = member_or_not_found(db, workspace_id, account_id)
    if not can_manage_members(member, workspace_id):
        raise HTTPException(status_code=403, detail="Workspace administrator permission required.")


def ingest_website_batch(
    workspace_id: UUID, batch: WebsiteLogBatch, request: Request, db: Session, test_inbox: TestInbox | None,
) -> BatchReceipt:
    try:
        source = authenticate_source(db, workspace_id, request.headers.getlist("authorization"))
    except PermissionError as error:
        raise HTTPException(status_code=401, detail=str(error)) from error
    try:
        receipt = receive_batch(db, source, batch.events, notify=test_inbox is not None)
        db.commit()
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error
    if test_inbox is not None:
        try:
            process_notices(db, workspace_id, test_inbox)
            db.commit()
        except SQLAlchemyError:
            db.rollback()
            logger.warning("Test inbox processing did not complete; notices remain queued.")
    return receipt


def website_source_router(
    resolve_verified_account: Callable[..., UUID], *, test_inbox: TestInbox | None = None,
) -> APIRouter:
    router = APIRouter(prefix="/workspaces/{workspace_id}/website-source", route_class=JSONRequestRoute)
    Account = Annotated[UUID, Depends(resolve_verified_account)]

    @router.get("")
    def health(workspace_id: UUID, account: Account, db: Database, response: Response) -> SourceInfo:
        member_or_not_found(db, workspace_id, account)
        response.headers["Cache-Control"] = "no-store"
        return source_state(db.get(WebsiteSource, workspace_id), datetime.now(UTC))

    @router.post("", status_code=201)
    def connect(
        workspace_id: UUID, account: Account, db: Database, request: Request, response: Response,
    ) -> SourceReceipt:
        require_source_admin(request, db, workspace_id, account)
        try:
            receipt = issue_source_token(db, workspace_id)
            db.commit()
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        response.headers["Cache-Control"] = "no-store"
        return receipt

    @router.delete("", status_code=204)
    def disconnect(workspace_id: UUID, account: Account, db: Database, request: Request) -> Response:
        require_source_admin(request, db, workspace_id, account)
        source = locked_source(db, workspace_id)
        if source is not None and source.revoked_at is None:
            source.revoked_at = datetime.now(UTC)
        db.commit()
        return Response(status_code=204, headers={"Cache-Control": "no-store"})

    @router.get("/alerts")
    def alerts(workspace_id: UUID, account: Account, db: Database, response: Response) -> AlertList:
        member_or_not_found(db, workspace_id, account)
        response.headers["Cache-Control"] = "no-store"
        return list_alerts(db, workspace_id)

    @router.get("/alerts/{alert_id}")
    def alert_review(
        workspace_id: UUID, alert_id: UUID, account: Account, db: Database, response: Response,
        after: UUID | None = None,
    ) -> AlertReview:
        member_or_not_found(db, workspace_id, account)
        alert = read_alert(db, workspace_id, alert_id, after)
        if alert is None:
            raise HTTPException(status_code=404, detail="Alert not found.")
        response.headers["Cache-Control"] = "no-store"
        return alert

    @router.post("/events")
    def ingest(workspace_id: UUID, batch: WebsiteLogBatch, request: Request, db: Database) -> BatchReceipt:
        return ingest_website_batch(workspace_id, batch, request, db, test_inbox)

    return router
