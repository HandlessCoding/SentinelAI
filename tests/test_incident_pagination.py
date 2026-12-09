"""Exercise the incident queue with synthetic cases through its HTTP route."""

import unittest
from datetime import UTC, datetime, timedelta
from uuid import UUID

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from backend.database import get_session
from backend.investigations import router
from backend.models import Base, Incident


class IncidentPaginationTests(unittest.TestCase):
    def setUp(self):
        engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        self.addCleanup(engine.dispose)
        Base.metadata.create_all(engine, tables=[Incident.__table__])
        start = datetime(2026, 12, 4, tzinfo=UTC)
        with Session(engine) as db:
            db.add_all([
                Incident(id=UUID(int=2), title="Second", status="open", updated_at=start),
                Incident(id=UUID(int=1), title="First", status="investigating", updated_at=start),
                Incident(id=UUID(int=3), title="Older", status="open", updated_at=start - timedelta(seconds=1)),
                Incident(id=UUID(int=4), title="Resolved", status="resolved", updated_at=start + timedelta(seconds=1)),
            ])
            db.commit()

        def session():
            with Session(engine) as db:
                yield db

        app = FastAPI()
        app.include_router(router)
        app.dependency_overrides[get_session] = session
        self.client = self.enterContext(TestClient(app))

    def page(self, **params):
        response = self.client.get("/incidents", params=params)
        self.assertEqual(response.status_code, 200)
        return response.json()

    def test_default_filter_stable_ties_and_summary_only(self):
        first = self.page(limit=2)
        self.assertEqual([item["title"] for item in first["incidents"]], ["First", "Second"])
        self.assertEqual(set(first["incidents"][0]), {"id", "title", "status", "updated_at"})
        tail = self.page(limit=2, cursor=first["next_cursor"])
        self.assertEqual([item["title"] for item in tail["incidents"]], ["Older"])
        self.assertIsNone(tail["next_cursor"])
        self.assertEqual([item["title"] for item in self.page(status="resolved")["incidents"]], ["Resolved"])
        self.assertEqual(self.page(status="all")["incidents"][0]["title"], "Resolved")

    def test_invalid_boundaries_and_filter_scope(self):
        cursor = self.page(limit=1)["next_cursor"]
        for params in ({"limit": 0}, {"cursor": "!"}, {"status": "unknown"},
                       {"limit": 1, "status": "resolved", "cursor": cursor}, {"limit": 2, "cursor": cursor}):
            with self.subTest(params=params):
                self.assertEqual(self.client.get("/incidents", params=params).status_code, 422)
