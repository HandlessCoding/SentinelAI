"""Disposable PostgreSQL end-to-end checks for offline-only alert evidence."""

import json
import os
from pathlib import Path
from uuid import UUID

from fastapi.testclient import TestClient
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from backend.database import get_engine
from backend.local_auth import ORIGIN
from backend.main import create_app, load_local_model
from backend.models import Alert
from ml.inference import read_prediction_csv
from verification.zeek_context_dashboard import ROOT, TABLE, make_app, seed


def login(client):
    client.headers["Origin"] = ORIGIN
    client.post(
        "/auth/login", json={"password": os.environ["SENTINEL_CONTEXT_FIXTURE_PASSWORD"]}
    ).raise_for_status()


def client_for(app):
    return TestClient(app, base_url="http://127.0.0.1:8001", client=("127.0.0.1", 49152))


def run(out):
    engine = get_engine()
    model = load_local_model()
    first = seed(engine, model)
    second = seed(engine, model)
    assert first == second and len(first.alert_ids) == 2
    ids = [str(value) for value in first.alert_ids]
    records = list(read_prediction_csv(ROOT / "examples" / "unsw_nb15_inference.csv"))
    with client_for(make_app(engine)) as app:
        assert app.get(f"/alerts/{ids[0]}").status_code == 401
        login(app)
        exact = [app.get(f"/alerts/{value}").raise_for_status().json() for value in ids]
        assert exact[0]["offline_flow_evidence"] == {"dns_queries": ["demo.example"], "tls": None}, exact[0]
        assert exact[1]["offline_flow_evidence"] == {
            "dns_queries": [],
            "tls": {"version": "TLSv13", "established": True},
        }, exact[1]
        expected = app.post("/predict", json={"records": records}).raise_for_status().json()["predictions"]
        assert all(
            item["attack_probability"] == expected[item["record_index"]]["attack_probability"]
            for item in exact
        )
        ordinary = (
            app.post(
                "/analyze",
                json={"records": records},
                headers={"Idempotency-Key": "normal-upload-unlinked"},
            )
            .raise_for_status()
            .json()
        )
        other = ordinary["alert_ids"][0]
        assert other not in ids
        no_evidence = app.get(f"/alerts/{other}").raise_for_status().json()
        assert no_evidence["offline_flow_evidence"] is None
        attempted = app.post(
            "/analyze",
            headers={"Idempotency-Key": "reject-uploaded-provenance"},
            json={"records": records, "offline_flow_evidence": exact[0]["offline_flow_evidence"]},
        )
        assert attempted.status_code == 422
        alerts = app.get("/alerts/page").raise_for_status().json()
        assert all("offline_flow_evidence" not in row for row in alerts["alerts"])
    with client_for(create_app()) as plain:
        login(plain)
        assert "offline_flow_evidence" not in plain.get(f"/alerts/{ids[0]}").raise_for_status().json()
    with Session(engine) as db, db.begin():
        db.execute(
            update(TABLE)
            .where(TABLE.c.alert_id == UUID(ids[0]))
            .values(
                payload={"dns_queries": ["private.internal"], "tls": None},
            )
        )
    try:
        with client_for(make_app(engine)) as client:
            login(client)
            malformed = client.get(f"/alerts/{ids[0]}").raise_for_status().json()
            assert malformed["offline_flow_evidence"] is None
            assert malformed["attack_probability"] == exact[0]["attack_probability"]
    finally:
        with Session(engine) as db, db.begin():
            db.execute(
                update(TABLE)
                .where(TABLE.c.alert_id == UUID(ids[0]))
                .values(
                    payload=exact[0]["offline_flow_evidence"],
                )
            )
    with client_for(make_app(engine)) as reopened:
        login(reopened)
        assert (
            reopened.get(f"/alerts/{ids[0]}").raise_for_status().json()["offline_flow_evidence"]
            == exact[0]["offline_flow_evidence"]
        )
    with Session(engine) as db:
        assert db.scalar(select(func.count()).select_from(TABLE)) == 2
        assert db.scalar(select(func.count()).select_from(Alert)) == 4
    out.write_text(json.dumps({"dns": ids[0], "tls": ids[1], "unlinked": other}), encoding="utf-8")
    print(
        "SIGNED_IN_API_PASS: persisted exact evidence, replay, process reopen, unchanged scores, legacy and auth boundaries"
    )


if __name__ == "__main__":
    run(Path(os.environ["SENTINEL_CONTEXT_RESULT"]))
