"""Exercise the website log contract through the scoped company API."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from backend.local_auth import ORIGIN
from backend.models import WebsiteEvent, WebsiteSource
import test_workspace_api as workspace_fixture
from test_workspace_api import BASE, FIRST, SECOND

SOURCE = f"{BASE}/website-source"


class WebsiteFixture(workspace_fixture.WorkspaceApiFixture):
    def connect(self, client, path=SOURCE):
        response = client.post(path, headers={"Origin": ORIGIN})
        self.assertEqual(response.status_code, 201, response.text)
        self.assertIn("no-store", response.headers["cache-control"])
        return response.json()

    def deliver(self, source, events, workspace=FIRST):
        return self.client().post(f"/workspaces/{workspace}/website-source/events", json={"events": events},
                                  headers={"Authorization": f"Bearer {source['token']}"})

    def sample(self, **overrides):
        return {"event_id": str(uuid4()), "occurred_at": datetime.now(UTC).isoformat(),
                "method": "POST", "route": "sign_in", "status": 401,
                "outcome": "invalid_credentials", **overrides}


class WebsiteIngestTests(WebsiteFixture):
    def test_scoped_feed_retries_and_drops_fields(self):
        admin = self.client("fixture-admin")
        source = self.connect(admin)
        event = self.sample(password="dummy-secret", headers={"Cookie": "fixture-only"},
                            query="token=not-retained", body={"password": "not-retained"})
        first = self.deliver(source, [event])
        self.assertEqual(first.json(), {"accepted": 1, "duplicates": 0})
        self.assertEqual(self.deliver(source, [event]).json(), {"accepted": 0, "duplicates": 1})
        self.assertEqual(self.deliver(source, [event], SECOND).status_code, 401)
        info = admin.get(SOURCE).json()
        self.assertEqual(info["state"], "healthy")
        self.assertNotIn("token", info)
        self.assertNotIn("dummy-secret", first.text)
        with Session(self.engine) as db:
            row = db.scalars(select(WebsiteEvent)).one()
            self.assertEqual((row.workspace_id, row.route, row.outcome), (FIRST, "sign_in", "invalid_credentials"))
            stored_source = db.scalars(select(WebsiteSource)).one()
            self.assertNotEqual(stored_source.token_digest, source["token"])
            self.assertEqual(len(stored_source.token_digest), 64)

    def test_stale_revoked_and_reconnected(self):
        admin = self.client("fixture-admin")
        source = self.connect(admin)
        self.assertEqual(admin.get(SOURCE).json()["state"], "delayed")
        self.assertEqual(self.deliver(source, []).status_code, 200)
        self.assertEqual(admin.get(SOURCE).json()["state"], "healthy")
        with Session(self.engine) as db, db.begin():
            db.execute(update(WebsiteSource).values(last_heartbeat=datetime.now(UTC) - timedelta(minutes=6)))
        self.assertEqual(admin.get(SOURCE).json()["state"], "delayed")
        self.assertEqual(admin.delete(SOURCE, headers={"Origin": ORIGIN}).status_code, 204)
        self.assertEqual(admin.get(SOURCE).json()["state"], "disconnected")
        self.assertEqual(self.deliver(source, [self.sample()]).status_code, 401)
        new = self.connect(admin)
        self.assertNotEqual(source["token"], new["token"])
        self.assertEqual(self.deliver(source, []).status_code, 401)
        self.assertEqual(self.deliver(new, []).status_code, 200)

    def test_management_and_input_boundaries(self):
        admin = self.client("fixture-admin")
        trainee = self.client("fixture-trainee")
        self.assertEqual(trainee.post(SOURCE, headers={"Origin": ORIGIN}).status_code, 403)
        self.assertEqual(self.client("fixture-foreign").get(SOURCE).status_code, 404)
        source = self.connect(admin)
        self.assertEqual(admin.post(SOURCE, headers={"Origin": ORIGIN}).status_code, 409)
        rejected = self.deliver(source, [self.sample(route="/sign-in?password=dummy-secret")])
        self.assertEqual(rejected.status_code, 422)
        self.assertNotIn("dummy-secret", rejected.text)
        oversized = [self.sample() for _ in range(101)]
        self.assertEqual(self.deliver(source, oversized).status_code, 422)
        original = self.sample()
        self.assertEqual(self.deliver(source, [original]).status_code, 200)
        self.assertEqual(self.deliver(source, [self.sample(), {**original, "status": 403}]).status_code, 409)
        self.assertEqual(self.count(WebsiteEvent), 1)
