"""Opt-in local handoff of bounded summaries from an already-produced fixture report."""

from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Response
from fastapi.responses import FileResponse
from pydantic import AwareDatetime, BaseModel, ConfigDict, StrictBool, field_validator, model_validator
from sqlalchemy import (
    JSON,
    Column,
    DateTime,
    ForeignKey,
    MetaData,
    String,
    Table,
    UniqueConstraint,
    Uuid,
    func,
    select,
)
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from backend.database import get_engine, get_session
from backend.local_auth import ORIGIN
from backend.main import create_app, load_local_model
from backend.models import Alert, Incident
from backend.request_limits import JSONRequestRoute
from tools.file_triage.fixtures import Symbol

REHEARSAL_DB = "sentinelai_incident_handoff_demo"
PAGE = Path(__file__).with_name("incident_handoff_web")
FIXTURES = {"clock.pe.bin": "GetTickCount", "process.pe.bin": "GetCurrentProcessId", "constant.pe.bin": None}
LIMIT = "Analyst-submitted static fixture evidence, not proof of execution, intent, file safety or network origin."
OPERATOR = "signed-in local analyst"
ALERT_LIMIT = 50
router = APIRouter(route_class=JSONRequestRoute)
DB = Annotated[Session, Depends(get_session)]
table = Table(
    "local_incident_fixture_reports",
    MetaData(),
    Column("id", Uuid, primary_key=True, default=uuid4),
    Column("incident_id", Uuid, ForeignKey(Incident.__table__.c.id), nullable=False),
    Column("alert_id", Uuid, ForeignKey(Alert.__table__.c.id), nullable=False),
    Column("fingerprint", String(64), nullable=False),
    Column("report", JSON, nullable=False),
    Column("attached_by", String(40), nullable=False),
    Column("attached_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    UniqueConstraint("incident_id", "alert_id", "fingerprint"),
)
_PAGE_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; connect-src 'self'; "
    "base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
}


class Check(BaseModel):
    model_config = ConfigDict(extra="forbid")

    outcome: Literal["match", "no_match", "unavailable", "failed"]
    symbol: Symbol | None

    @model_validator(mode="after")
    def match_requires_one_symbol(self):
        if (self.outcome == "match") != (self.symbol is not None):
            raise ValueError("Only a match may name its tracked symbol.")
        return self


class Report(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: Literal["fixture-static-v1"]
    fixture: Literal["clock.pe.bin", "process.pe.bin", "constant.pe.bin"]
    capa: Check
    ghidra: Check

    @model_validator(mode="after")
    def limit_to_expected_fixture_symbol(self):
        expected = FIXTURES[self.fixture]
        if any(check.symbol and check.symbol != expected for check in (self.capa, self.ghidra)):
            raise ValueError("This fixture does not support the submitted symbol.")
        return self


class Confirmation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alert_id: UUID
    confirmed: StrictBool
    report: Report


class Attachment(BaseModel):
    id: UUID
    incident_id: UUID
    alert_id: UUID
    report: Report
    attached_by: str
    attached_at: AwareDatetime
    limit: Literal[
        "Analyst-submitted static fixture evidence, not proof of execution, intent, file safety or network origin."
    ] = LIMIT

    @field_validator("attached_at", mode="before")
    @classmethod
    def audit_timestamp_is_utc(cls, value):
        # SQLite's test store strips the timezone from its UTC server timestamp.
        if isinstance(value, datetime) and value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC) if isinstance(value, datetime) else value


@router.get("/incident-handoff", include_in_schema=False)
def preview():
    return FileResponse(PAGE / "index.html", headers=_PAGE_HEADERS)


@router.get("/incident-handoff.js", include_in_schema=False)
def preview_script():
    return FileResponse(PAGE / "handoff.js", media_type="application/javascript", headers=_PAGE_HEADERS)


@router.get("/incidents/{incident_id}/fixture-reports", response_model=list[Attachment])
def list_reports(incident_id: UUID, db: DB):
    if db.get(Incident, incident_id) is None:
        raise HTTPException(404, "Incident not found.")
    return (
        db.execute(
            select(table)
            .where(table.c.incident_id == incident_id)
            .order_by(table.c.attached_at.desc(), table.c.id.desc())
            .limit(ALERT_LIMIT)
        )
        .mappings()
        .all()
    )


def _eligible_alert(db, incident_id, alert_id):
    if db.get(Incident, incident_id) is None:
        raise HTTPException(404, "Incident not found.")
    query = select(Alert.id).where(Alert.id == alert_id, Alert.incident_id == incident_id).with_for_update()
    if db.scalar(query) is None:
        raise HTTPException(409, "Select an alert that belongs to this incident.")


def _persist(db, incident_id, alert_id, report):
    digest = sha256(report.model_dump_json().encode()).hexdigest()
    unique_key = [table.c.incident_id, table.c.alert_id, table.c.fingerprint]
    insert = pg_insert if db.get_bind().dialect.name == "postgresql" else sqlite_insert
    command = (
        insert(table)
        .values(
            incident_id=incident_id,
            alert_id=alert_id,
            report=report.model_dump(mode="json"),
            fingerprint=digest,
            attached_by=OPERATOR,
        )
        .on_conflict_do_nothing(index_elements=unique_key)
        .returning(table)
    )
    row = db.execute(command).mappings().one_or_none()
    if row is not None:
        return row, True
    return db.execute(
        select(table).where(
            table.c.incident_id == incident_id,
            table.c.alert_id == alert_id,
            table.c.fingerprint == digest,
        )
    ).mappings().one(), False


@router.post("/incidents/{incident_id}/fixture-reports", response_model=Attachment, status_code=201)
def attach_report(incident_id: UUID, body: Confirmation, response: Response, db: DB):
    if not body.confirmed:
        raise HTTPException(422, "Explicit analyst confirmation is required.")
    _eligible_alert(db, incident_id, body.alert_id)
    row, new = _persist(db, incident_id, body.alert_id, body.report)
    result = Attachment.model_validate(row)
    db.commit()
    if not new:
        response.status_code = 200
    return result


def _app_for_engine(engine, model_loader=load_local_model):
    app = create_app(model_loader)
    if app.state.local_auth is None or app.state.local_auth.origin != ORIGIN:
        raise RuntimeError("The incident handoff requires the normal localhost analyst sign-in.")

    def local_session():
        with Session(engine, expire_on_commit=False) as db:
            yield db

    app.dependency_overrides[get_session] = local_session
    app.include_router(router)
    return app


def make_preview_app():
    engine = get_engine()
    if engine.url.database != REHEARSAL_DB or engine.url.host != "127.0.0.1":
        raise RuntimeError("Use the dedicated loopback SentinelAI incident handoff database.")
    app = _app_for_engine(engine)
    table.create(engine, checkfirst=True)
    return app


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(make_preview_app(), host="127.0.0.1", port=8001)
