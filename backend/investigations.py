"""Store suspected-attack alerts and support analyst investigation workflows."""

import json
from base64 import b64decode, urlsafe_b64encode
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from pydantic import AwareDatetime
from sqlalchemy import String, and_, case, cast, distinct, func, or_, select, true
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session, aliased

from backend.alert_explanations import explain_alerts, explanation_info
from backend.batch_processing import predict_records, request_digest
from backend.database import get_session
from backend.investigation_schemas import (
    AlertCursor,
    AlertDay,
    AlertDetail,
    AlertInfo,
    AlertPage,
    AlertStatus,
    AnalysisReceipt,
    IncidentCreate,
    IncidentCursor,
    IncidentFilter,
    IncidentInfo,
    IncidentPage,
    IncidentSummary,
    IncidentUpdate,
    NoteCreate,
    NoteInfo,
    OverviewSummary,
)
from backend.models import Alert, AlertExplanation, AnalystNote, Incident, PredictionBatch
from backend.request_limits import JSONRequestRoute
from backend.schemas import ErrorResponse, PredictRequest

router = APIRouter(route_class=JSONRequestRoute)
Database = Annotated[Session, Depends(get_session)]
IdempotencyKey = Annotated[str, Header(pattern=r"^[A-Za-z0-9._:-]{1,128}$")]


def receipt(batch, alert_ids):
    return AnalysisReceipt(
        batch_id=batch.id,
        record_count=batch.record_count,
        model_version=batch.model_version,
        decision_threshold=batch.decision_threshold,
        prediction_timestamp=batch.prediction_timestamp,
        alert_ids=alert_ids,
    )


def stored_receipt(db, batch, digest):
    if batch.request_sha256 != digest:
        raise HTTPException(status_code=409, detail="This idempotency key was used for a different batch.")
    alert_ids = db.scalars(select(Alert.id).where(Alert.batch_id == batch.id).order_by(Alert.record_index))
    return receipt(batch, list(alert_ids))


@router.post(
    "/analyze",
    response_model=AnalysisReceipt,
    status_code=201,
    responses={
        200: {"model": AnalysisReceipt, "description": "Replayed batch"},
        409: {"model": ErrorResponse, "description": "Idempotency key conflicts with a previous batch"},
        503: {"model": ErrorResponse, "description": "Database temporarily unavailable"},
    },
)
def analyze(batch: PredictRequest, request: Request, response: Response, db: Database,
            idempotency_key: IdempotencyKey):
    """Analyze prepared records and save one alert for each suspected attack."""
    return save_analysis(batch, request.app.state.model, response, db, idempotency_key)


def save_analysis(batch, model, response, db, idempotency_key, *, on_saved=None):
    """Persist scoring and any operator-supplied offline evidence in one transaction."""
    digest = request_digest(batch.records)
    by_key = select(PredictionBatch).where(PredictionBatch.idempotency_key == idempotency_key)
    existing = db.scalar(by_key)
    if existing is not None:
        response.status_code = 200
        return stored_receipt(db, existing, digest)

    predictions = predict_records(model, batch.records)
    explanations = explain_alerts(model, batch.records, predictions)
    created = db.scalar(
        insert(PredictionBatch)
        .values(
            idempotency_key=idempotency_key,
            request_sha256=digest,
            record_count=len(batch.records),
            model_version=model.model_version,
            decision_threshold=model.decision_threshold,
            prediction_timestamp=datetime.now(UTC),
        )
        .on_conflict_do_nothing(constraint="uq_prediction_batches_idempotency_key")
        .returning(PredictionBatch)
    )
    if created is None:
        # A concurrent insertion won and committed. Read its receipt.
        response.status_code = 200
        return stored_receipt(db, db.scalars(by_key).one(), digest)

    alerts = [
        Alert(batch_id=created.id, record_index=index, attack_probability=prediction["attack_probability"])
        for index, prediction in enumerate(predictions)
        if prediction["label"] == 1
    ]
    db.add_all(alerts)
    db.flush()
    db.add_all(
        AlertExplanation(alert_id=alert.id, summary=explanations[alert.record_index])
        for alert in alerts if alert.record_index in explanations
    )
    if on_saved is not None:
        on_saved(db, alerts)
    result = receipt(created, [alert.id for alert in alerts])
    db.commit()
    return result


def alert_query():
    return (
        select(Alert, PredictionBatch.model_version, PredictionBatch.prediction_timestamp, Incident.status)
        .join(PredictionBatch, Alert.batch_id == PredictionBatch.id)
        .outerjoin(Incident, Alert.incident_id == Incident.id)
    )


def alert_info(row):
    alert, model_version, timestamp, status = row
    return AlertInfo(
        id=alert.id,
        batch_id=alert.batch_id,
        record_index=alert.record_index,
        attack_probability=alert.attack_probability,
        model_version=model_version,
        prediction_timestamp=timestamp,
        investigation_status=status or "unreviewed",
        incident_id=alert.incident_id,
    )


def overview_boundaries(day_start):
    if day_start is None:
        today = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
        return [today + timedelta(days=i) for i in range(-6, 2)]
    try:
        bounds = [day.astimezone(UTC) for day in day_start]
    except (ValueError, OverflowError):
        raise HTTPException(status_code=422, detail="Invalid day boundary.") from None
    for start, end in zip(bounds[:-1], bounds[1:], strict=True):
        if not timedelta(hours=20) <= end - start <= timedelta(hours=28):
            raise HTTPException(status_code=422, detail="Supply eight consecutive day boundaries.")
    return bounds


def overview_query(bounds):
    timestamp = PredictionBatch.prediction_timestamp
    totals = (
        select(
            func.count().label("total_alerts"),
            func.count().filter(Alert.incident_id.is_(None)).label("unreviewed_alerts"),
            func.count(distinct(case((Incident.status.in_(("open", "investigating")), Incident.id)))).label(
                "active_incidents"
            ),
            func.count(distinct(case((Incident.status == "resolved", Incident.id)))).label("resolved_incidents"),
        )
        .select_from(Alert)
        .outerjoin(Incident, Alert.incident_id == Incident.id)
        .cte()
    )
    buckets = [
        func.count().filter(and_(timestamp >= start, timestamp < end)).label(f"day_{index}")
        for index, (start, end) in enumerate(zip(bounds[:-1], bounds[1:], strict=True))
    ]
    trend = (
        select(*buckets)
        .select_from(Alert)
        .join(PredictionBatch, Alert.batch_id == PredictionBatch.id)
        .where(timestamp >= bounds[0], timestamp < bounds[-1])
        .cte()
    )
    recent = alert_query().order_by(timestamp.desc(), Alert.id).limit(5).cte()
    recent_alert = aliased(Alert, recent)
    # One statement keeps aggregates and the recent sample on the same database snapshot.
    return (
        select(*totals.c, *trend.c, recent_alert, recent.c.model_version, recent.c.prediction_timestamp, recent.c.status)
        .select_from(totals.join(trend, true()).outerjoin(recent, true()))
        .order_by(recent.c.prediction_timestamp.desc(), recent_alert.id)
    )


@router.get("/overview", response_model=OverviewSummary)
def get_overview(
    db: Database,
    day_start: Annotated[list[AwareDatetime] | None, Query(min_length=8, max_length=8)] = None,
):
    bounds = overview_boundaries(day_start)
    rows = db.execute(overview_query(bounds)).all()
    metrics = rows[0]._mapping
    return OverviewSummary(
        total_alerts=metrics["total_alerts"],
        unreviewed_alerts=metrics["unreviewed_alerts"],
        active_incidents=metrics["active_incidents"],
        resolved_incidents=metrics["resolved_incidents"],
        trend=[AlertDay(start=start, count=metrics[f"day_{index}"]) for index, start in enumerate(bounds[:-1])],
        recent_alerts=[alert_info(row[-4:]) for row in rows if row[-4] is not None],
    )


def filtered_alert_query(status, batch_id, min_probability):
    query = alert_query().order_by(PredictionBatch.prediction_timestamp.desc(), Alert.id)
    if status == "unreviewed":
        query = query.where(Alert.incident_id.is_(None))
    elif status is not None:
        query = query.where(Incident.status == status)
    if batch_id is not None:
        query = query.where(Alert.batch_id == batch_id)
    if min_probability is not None:
        query = query.where(Alert.attack_probability >= min_probability)
    return query


@router.get("/alerts", response_model=list[AlertInfo])
def list_alerts(
    db: Database, status: AlertStatus | None = None, batch_id: UUID | None = None,
    min_probability: Annotated[float | None, Query(ge=0, le=1)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    query = filtered_alert_query(status, batch_id, min_probability)
    return [alert_info(row) for row in db.execute(query.limit(limit).offset(offset))]


def search_alerts(query, search):
    if not search:
        return query
    fields = (
        cast(Alert.id, String).icontains(search, autoescape=True),
        cast(Alert.batch_id, String).icontains(search, autoescape=True),
        PredictionBatch.model_version.icontains(search, autoescape=True),
    )
    matches = [
        predicate for label, predicate in (
            ("unreviewed", Alert.incident_id.is_(None)), ("open", Incident.status == "open"),
            ("investigating", Incident.status == "investigating"), ("resolved", Incident.status == "resolved"),
        ) if search in label
    ]
    return query if search in "suspected attack" else query.where(or_(*fields, *matches))


@router.get("/alerts/page", response_model=AlertPage)
def list_alert_page(
    db: Database, status: AlertStatus | None = None, batch_id: UUID | None = None,
    min_probability: Annotated[float | None, Query(ge=0, le=1)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    cursor: Annotated[str | None, Query(min_length=1, max_length=512)] = None,
    q: Annotated[str | None, Query(max_length=160)] = None,
):
    search = (q or "").strip().lower()
    if chr(0) in search:
        raise HTTPException(status_code=422, detail="Invalid alert search text.")
    query = search_alerts(filtered_alert_query(status, batch_id, min_probability), search)
    scope_fields = [status, str(batch_id) if batch_id else None, min_probability, limit]
    if search:
        scope_fields.append(search)
    scope = sha256(json.dumps(scope_fields).encode()).hexdigest()
    if cursor is not None:
        try:
            boundary = AlertCursor.model_validate_json(b64decode(cursor, altchars=b"-_", validate=True))
            if boundary.scope != scope:
                raise ValueError("cursor scope mismatch")
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid cursor for these alert filters.") from None
        timestamp = PredictionBatch.prediction_timestamp
        # Descending timestamp, but ascending UUID within a tied timestamp.
        query = query.where(or_(
            timestamp < boundary.timestamp,
            and_(timestamp == boundary.timestamp, Alert.id > boundary.alert_id),
        ))

    rows = db.execute(query.limit(limit + 1)).all()
    alerts = [alert_info(row) for row in rows[:limit]]
    next_cursor = None
    if len(rows) > limit:
        last = alerts[-1]
        timestamp = last.prediction_timestamp
        marker = AlertCursor(
            scope=scope, timestamp=timestamp.replace(tzinfo=timestamp.tzinfo or UTC), alert_id=last.id,
        )
        next_cursor = urlsafe_b64encode(marker.model_dump_json().encode()).decode()
    return AlertPage(alerts=alerts, next_cursor=next_cursor)


@router.get("/alerts/{alert_id}", response_model=AlertDetail, response_model_exclude_unset=True)
def get_alert(alert_id: UUID, request: Request, db: Database):
    row = db.execute(alert_query().where(Alert.id == alert_id)).one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    stored = None
    if getattr(request.app.state, "local_auth", None) is not None:
        stored = db.get(AlertExplanation, alert_id)
    alert = alert_info(row)
    summary = explanation_info(stored.summary, alert.attack_probability) if stored is not None else None
    payload = alert.model_dump() | {"explanation": summary}
    context_reader = getattr(request.app.state, "offline_alert_context", None)
    if context_reader is not None and getattr(request.app.state, "local_auth", None) is not None:
        payload["offline_flow_evidence"] = context_reader(db, alert_id)
    return AlertDetail(**payload)


@router.get("/incidents", response_model=IncidentPage)
def list_incident_page(
    db: Database, status: IncidentFilter = "active",
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    cursor: Annotated[str | None, Query(min_length=1, max_length=512)] = None,
):
    query = select(Incident.id, Incident.title, Incident.status, Incident.updated_at)
    if status == "active":
        query = query.where(Incident.status.in_(("open", "investigating")))
    elif status == "resolved":
        query = query.where(Incident.status == "resolved")
    if cursor is not None:
        try:
            boundary = IncidentCursor.model_validate_json(b64decode(cursor, altchars=b"-_", validate=True))
            if (boundary.status, boundary.limit) != (status, limit):
                raise ValueError("cursor scope mismatch")
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid cursor for this incident filter.") from None
        query = query.where(or_(
            Incident.updated_at < boundary.updated_at,
            and_(Incident.updated_at == boundary.updated_at, Incident.id > boundary.incident_id),
        ))
    rows = db.execute(query.order_by(Incident.updated_at.desc(), Incident.id).limit(limit + 1)).all()
    incidents = [
        IncidentSummary(id=row.id, title=row.title, status=row.status,
                        updated_at=row.updated_at.replace(tzinfo=row.updated_at.tzinfo or UTC))
        for row in rows[:limit]
    ]
    next_cursor = None
    if len(rows) > limit:
        last = incidents[-1]
        marker = IncidentCursor(status=status, limit=limit, updated_at=last.updated_at, incident_id=last.id)
        next_cursor = urlsafe_b64encode(marker.model_dump_json().encode()).decode()
    return IncidentPage(incidents=incidents, next_cursor=next_cursor)


def find_incident(db, incident_id, *, lock=False):
    incident = db.get(Incident, incident_id, with_for_update=lock)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return incident


def incident_info(db, incident):
    alert_ids = db.scalars(select(Alert.id).where(Alert.incident_id == incident.id).order_by(Alert.id))
    notes = db.scalars(
        select(AnalystNote).where(AnalystNote.incident_id == incident.id)
        .order_by(AnalystNote.created_at, AnalystNote.id)
    )
    return IncidentInfo(
        id=incident.id, title=incident.title, description=incident.description,
        status=incident.status, created_at=incident.created_at, updated_at=incident.updated_at,
        alert_ids=list(alert_ids), notes=[NoteInfo.model_validate(note) for note in notes],
    )


@router.post("/incidents", response_model=IncidentInfo, status_code=201)
def create_incident(body: IncidentCreate, db: Database):
    alerts = list(db.scalars(
        select(Alert).where(Alert.id.in_(body.alert_ids)).order_by(Alert.id).with_for_update()
    ))
    if len(alerts) != len(body.alert_ids):
        raise HTTPException(status_code=404, detail="One or more alerts were not found.")
    if any(alert.incident_id is not None for alert in alerts):
        raise HTTPException(status_code=409, detail="One or more alerts already belong to an incident.")
    incident = Incident(title=body.title, description=body.description)
    db.add(incident)
    db.flush()
    for alert in alerts:
        alert.incident_id = incident.id
    result = incident_info(db, incident)
    db.commit()
    return result


@router.get("/incidents/{incident_id}", response_model=IncidentInfo)
def get_incident(incident_id: UUID, db: Database):
    return incident_info(db, find_incident(db, incident_id))


@router.patch("/incidents/{incident_id}", response_model=IncidentInfo)
def update_incident(incident_id: UUID, body: IncidentUpdate, db: Database):
    incident = find_incident(db, incident_id, lock=True)
    for field, value in body.model_dump(exclude_unset=True).items():
        setattr(incident, field, value)
    incident.updated_at = datetime.now(UTC)
    result = incident_info(db, incident)
    db.commit()
    return result


@router.post("/incidents/{incident_id}/notes", response_model=NoteInfo, status_code=201)
def add_note(incident_id: UUID, body: NoteCreate, db: Database):
    find_incident(db, incident_id)
    note = AnalystNote(incident_id=incident_id, author=body.author, text=body.text)
    db.add(note)
    db.flush()
    result = NoteInfo.model_validate(note)
    db.commit()
    return result
