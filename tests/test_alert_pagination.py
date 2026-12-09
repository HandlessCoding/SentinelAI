"""Exercise synthetic alert pagination through the HTTP routes."""

from base64 import urlsafe_b64encode
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import json
import unittest
from uuid import UUID

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from backend.database import get_session
from backend.investigations import router
from backend.models import Alert, Base, Incident, PredictionBatch


class AlertPaginationTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        self.addCleanup(self.engine.dispose)
        Base.metadata.create_all(
            self.engine, tables=[PredictionBatch.__table__, Incident.__table__, Alert.__table__]
        )
        self.start = datetime(2026, 12, 4, tzinfo=UTC)
        self.add_batch(100, self.start, (3, 1, 2))
        self.add_batch(200, self.start - timedelta(seconds=1), (4,))

        def session():
            with Session(self.engine) as db:
                yield db

        app = FastAPI()
        app.include_router(router)
        app.dependency_overrides[get_session] = session
        self.client = self.enterContext(TestClient(app))

    def add_batch(self, number, timestamp, ids):
        with Session(self.engine) as db:
            batch_id = UUID(int=number)
            db.add(
                PredictionBatch(
                    id=batch_id,
                    idempotency_key=str(number),
                    request_sha256="a" * 64,
                    record_count=len(ids),
                    model_version="synthetic",
                    decision_threshold=0.5,
                    prediction_timestamp=timestamp,
                )
            )
            db.flush()
            db.add_all(
                Alert(id=UUID(int=value), batch_id=batch_id, record_index=index, attack_probability=0.9)
                for index, value in enumerate(ids)
            )
            db.commit()

    @staticmethod
    def ids(alerts):
        return [UUID(item["id"]).int for item in alerts]

    def test_tied_order_and_concurrent_newer_alert(self):
        response = self.client.get("/alerts/page", params={"limit": 2})
        self.assertEqual(response.status_code, 200)
        page = response.json()
        self.assertEqual(self.ids(page["alerts"]), [1, 2])

        self.add_batch(300, self.start + timedelta(seconds=1), (5,))
        tail = self.client.get("/alerts/page", params={"limit": 2, "cursor": page["next_cursor"]})
        self.assertEqual(tail.status_code, 200)
        self.assertEqual(self.ids(tail.json()["alerts"]), [3, 4])
        self.assertIsNone(tail.json()["next_cursor"])

        refreshed = self.client.get("/alerts/page", params={"limit": 2})
        self.assertEqual(self.ids(refreshed.json()["alerts"]), [5, 1])

    def test_filters_legacy_shape_and_malformed_or_wrong_scope_cursor(self):
        params = {"limit": 2, "status": "unreviewed", "batch_id": str(UUID(int=100)), "min_probability": 0.8}
        page = self.client.get("/alerts/page", params=params).json()
        self.assertEqual(self.ids(page["alerts"]), [1, 2])
        cursor = page["next_cursor"]
        legacy = self.client.get("/alerts", params={**params, "offset": 2})
        self.assertEqual(self.ids(legacy.json()), [3])
        for update in ({"limit": 3}, {"status": "open"}, {"min_probability": 0.95}, {"cursor": "!"}):
            with self.subTest(update=update):
                response = self.client.get("/alerts/page", params={**params, "cursor": cursor, **update})
                self.assertEqual(response.status_code, 422)

    def test_cursor_from_before_search_support_survives_blank_search(self):
        scope = sha256(json.dumps([None, None, None, 2]).encode()).hexdigest()
        payload = {"scope": scope, "timestamp": self.start.isoformat(), "alert_id": str(UUID(int=2))}
        cursor = urlsafe_b64encode(json.dumps(payload).encode()).decode()
        for search in (None, "  ", "synthetic"):
            with self.subTest(search=search):
                params = {"limit": 2, "cursor": cursor}
                if search is not None:
                    params["q"] = search
                response = self.client.get("/alerts/page", params=params)
                if search == "synthetic":
                    self.assertEqual(response.status_code, 422)
                else:
                    self.assertEqual(response.status_code, 200)
                    self.assertEqual(self.ids(response.json()["alerts"]), [3, 4])

    def test_search_is_case_insensitive_literal_and_cursor_scoped(self):
        page = self.client.get("/alerts/page", params={"q": "SYNTHETIC", "limit": 1}).json()
        self.assertEqual(self.ids(page["alerts"]), [1])
        self.assertEqual(
            self.client.get("/alerts/page", params={"q": "%"}).json(),
            {"alerts": [], "next_cursor": None},
        )
        response = self.client.get(
            "/alerts/page",
            params={"q": "unreviewed", "limit": 1, "cursor": page["next_cursor"]},
        )
        self.assertEqual(response.status_code, 422)

    def test_overview_aggregates_once_per_incident_and_caps_recent_alerts(self):
        self.add_batch(300, self.start + timedelta(hours=1), (5, 6, 7, 8, 9))
        self.add_batch(400, self.start + timedelta(days=1), (10,))
        active, resolved, orphan = (UUID(int=i) for i in (501, 502, 503))
        with Session(self.engine) as db:
            db.add_all(
                Incident(id=incident_id, title="synthetic", status=status)
                for incident_id, status in (
                    (active, "open"),
                    (resolved, "resolved"),
                    (orphan, "investigating"),
                )
            )
            db.flush()
            for value, incident_id in ((1, active), (2, active), (3, resolved)):
                db.get(Alert, UUID(int=value)).incident_id = incident_id
            db.commit()

        bounds = [(self.start + timedelta(days=i)).isoformat() for i in range(-6, 2)]
        response = self.client.get("/overview", params=[("day_start", day) for day in bounds])
        self.assertEqual(response.status_code, 200)
        summary = response.json()
        self.assertEqual(
            [
                summary[key]
                for key in ("total_alerts", "unreviewed_alerts", "active_incidents", "resolved_incidents")
            ],
            [10, 7, 1, 1],
        )
        self.assertEqual([day["count"] for day in summary["trend"]], [0, 0, 0, 0, 0, 1, 8])
        self.assertEqual(self.ids(summary["recent_alerts"]), [10, 5, 6, 7, 8])

    def test_overview_respects_a_23_hour_local_day(self):
        start = datetime(2026, 3, 8, 5, tzinfo=UTC)
        for index, minutes in enumerate((-1, 0, 1379, 1380)):
            self.add_batch(400 + index, start + timedelta(minutes=minutes), (20 + index,))
        bounds = [start - timedelta(days=i) for i in range(6, -1, -1)] + [start + timedelta(hours=23)]
        result = self.client.get("/overview", params=[("day_start", day.isoformat()) for day in bounds])
        self.assertEqual(result.status_code, 200)
        self.assertEqual([day["count"] for day in result.json()["trend"]], [0, 0, 0, 0, 0, 1, 2])

    def test_overview_empty_and_invalid_boundaries(self):
        with Session(self.engine) as db:
            for alert in db.query(Alert):
                db.delete(alert)
            db.commit()
        response = self.client.get("/overview")
        self.assertEqual(response.status_code, 200)
        summary = response.json()
        self.assertEqual(summary["total_alerts"], 0)
        self.assertEqual(summary["recent_alerts"], [])
        self.assertEqual([day["count"] for day in summary["trend"]], [0] * 7)
        for bounds in ([self.start.isoformat()], [self.start.isoformat()] * 8):
            with self.subTest(length=len(bounds)):
                response = self.client.get("/overview", params=[("day_start", day) for day in bounds])
                self.assertEqual(response.status_code, 422)

    def test_empty_page_has_no_cursor(self):
        response = self.client.get("/alerts/page", params={"status": "resolved"})
        self.assertEqual(response.json(), {"alerts": [], "next_cursor": None})
