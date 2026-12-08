"""Opt-in signed-in DNS/TLS preview for the bundled synthetic scoring input."""

from pathlib import Path

from fastapi import Response
from pydantic import ValidationError
from sqlalchemy import JSON, Column, ForeignKey, MetaData, Table, Uuid, select
from sqlalchemy.orm import Session

from backend.batch_processing import request_digest
from backend.database import get_engine, get_session
from backend.investigation_schemas import OfflineFlowEvidence
from backend.investigations import save_analysis
from backend.main import create_app, load_local_model
from backend.models import Alert
from backend.schemas import PredictRequest
from ml.inference import read_prediction_csv
from verification.zeek_alert_context import _fixture_connections, combine
from verification.zeek_dns_context import _capture_rows

FIXTURE_DB = "sentinelai_context_demo"
FIXTURE_INPUT_SHA256 = "3231e606b615d4f84fe18d3e3b35f23cc0c0b9d97a197a88d4a2e829c9955b32"
ROOT = Path(__file__).resolve().parents[1]
TABLE = Table(
    "offline_alert_flow_evidence",
    MetaData(),
    Column("alert_id", Uuid, ForeignKey(Alert.__table__.c.id, ondelete="CASCADE"), primary_key=True),
    Column("payload", JSON, nullable=False),
)


def _save_evidence(db: Session, alerts: list[Alert]) -> None:
    rows = [
        {
            "id": str(alert.id),
            "batch_id": str(alert.batch_id),
            "record_index": alert.record_index,
            "score": alert.attack_probability,
        }
        for alert in alerts
    ]
    # These immutable bindings describe a synthetic scoring bundle, not real Zeek feature conversion.
    source_by_record = {
        1: {"capture_id": "capture-a", "source_row": 1, "uid": "CShared"},
        2: {"capture_id": "capture-a", "source_row": 5, "uid": "CTls"},
    }
    receipts = [
        row | source_by_record[row["record_index"]] for row in rows if row["record_index"] in source_by_record
    ]
    connections = _fixture_connections() + [{"capture_id": "capture-a", "source_row": 5, "uid": "CTls"}]
    dns = _capture_rows("capture-a", "dns.jsonl") + _capture_rows("capture-b", "dns.jsonl")
    tls = _capture_rows("capture-a", "ssl.jsonl") + _capture_rows("capture-b", "ssl.jsonl")
    evidence = combine(rows, receipts, connections, dns, tls)
    payloads = [
        {"alert_id": alert.id, "payload": OfflineFlowEvidence.model_validate(item["evidence"]).model_dump()}
        for alert, item in zip(alerts, evidence, strict=True)
        if item["evidence"] is not None
    ]
    if payloads:
        db.execute(TABLE.insert(), payloads)


def load_evidence(db, alert_id):
    payload = db.scalar(select(TABLE.c.payload).where(TABLE.c.alert_id == alert_id))
    try:
        return OfflineFlowEvidence.model_validate(payload) if payload is not None else None
    except ValidationError:
        return None


def seed(engine, model):
    """Only the operator, never the HTTP body, can issue trusted fixture receipts."""
    if engine.url.database != FIXTURE_DB or engine.url.host != "127.0.0.1":
        raise ValueError("Offline evidence demo requires its dedicated loopback PostgreSQL database.")
    records = list(read_prediction_csv(ROOT / "examples" / "unsw_nb15_inference.csv"))
    batch = PredictRequest(records=records)
    if request_digest(batch.records) != FIXTURE_INPUT_SHA256:
        raise ValueError("The approved prepared fixture records changed or were reordered.")
    TABLE.create(engine, checkfirst=True)
    response = Response()
    with Session(engine, expire_on_commit=False) as db:
        return save_analysis(batch, model, response, db, "offline-flow-context-v1", on_saved=_save_evidence)


def make_app(engine):
    app = create_app(offline_context=load_evidence)
    if app.state.local_auth is None:
        raise RuntimeError("Sign-in is required for the offline flow evidence demo.")
    if engine.url.database != FIXTURE_DB or engine.url.host != "127.0.0.1":
        raise ValueError("Offline evidence demo requires its dedicated loopback PostgreSQL database.")

    def preview_session():
        with Session(engine, expire_on_commit=False) as db:
            yield db

    app.dependency_overrides[get_session] = preview_session
    return app


def main():
    import uvicorn

    engine = get_engine()
    app = make_app(engine)
    seed(engine, load_local_model())
    uvicorn.run(app, host="127.0.0.1", port=8001)


if __name__ == "__main__":
    main()
