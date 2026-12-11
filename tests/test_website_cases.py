"""Case/report acceptance in a local workspace with synthetic alert evidence."""

from datetime import UTC, datetime

from backend.local_auth import ORIGIN
from backend.models import WebsiteCase
import test_website_ingest as ingest
from test_workspace_api import ADMIN, BASE, SECOND, TRAINEE

ORIGIN_HEADER = {"Origin": ORIGIN}
ALERTS = f"{BASE}/website-source/alerts"


class WebsiteCaseTests(ingest.WebsiteFixture):
    def prepare(self, admin):
        source = self.connect(admin)
        when = datetime.now(UTC).isoformat()
        rows = [self.sample(occurred_at=when) for _ in range(4)]
        self.assertEqual(self.deliver(source, rows[:3]).status_code, 200)
        path = f"{ALERTS}/{admin.get(ALERTS).json()['alerts'][0]['id']}"
        return path, source, rows

    def write(self, client, path, body=None):
        return client.post(path, json=body, headers=ORIGIN_HEADER)

    def test_explicit_case_frozen_facts_confirmed_fields_and_scoped_redaction(self):
        admin = self.client("fixture-admin")
        base, source, rows = self.prepare(admin)
        path = f"{base}/case"
        self.assertEqual(admin.get(base).status_code, 200)
        self.assertIsNone(admin.get(path).json()["report"])
        self.assertEqual(self.count(WebsiteCase), 0)
        self.assertEqual(self.write(self.client("fixture-trainee"), path, {"template": "other"}).status_code, 403)
        self.assertEqual(admin.post(path, json={"template": "other"}).status_code, 403)
        draft = self.write(admin, path, {"template": "other"}).json()
        self.assertEqual(draft["status"], "draft")
        self.assertIsNone(draft["impact"])
        self.assertIsNone(draft["verdict"])
        self.assertEqual(draft["facts"]["site"], "First test website")
        self.assertEqual(draft["facts"]["reported_events"], 3)
        self.assertEqual(self.write(admin, path, {"template": "other"}).json()["id"], draft["id"])
        self.assertEqual(self.write(admin, path, {"template": "sign_in"}).status_code, 409)
        self.deliver(source, rows)
        self.assertEqual(admin.get(base).json()["alert"]["event_count"], 4)
        self.assertEqual(admin.get(path).json()["report"]["facts"], draft["facts"])
        self.assertEqual(self.write(admin, f"{path}/evidence", {"approved": False}).status_code, 422)
        summary = self.write(admin, f"{path}/evidence", {"approved": True}).json()
        self.assertTrue(summary["evidence_attached"])
        self.assertEqual(summary["redacted_preview"], "3 related website events in one five-minute window.")
        foreign = self.client("fixture-foreign")
        for target in (path, path.replace(str(ingest.FIRST), str(SECOND))):
            self.assertEqual(foreign.get(target).status_code, 404)
            self.assertEqual(self.write(foreign, f"{target}/evidence", {"approved": True}).status_code, 404)
        report = self.write(admin, f"{path}/confirm", {
            "confirmed": True, "verdict": "inconclusive", "impact": "unknown", "action": "Review synthetic context.",
        }).json()
        self.assertEqual((report["status"], report["impact"]), ("reviewed", "unknown"))
        self.assertEqual(self.count(WebsiteCase), 1)

    def test_case_cannot_override_high_alert_disposition(self):
        admin = self.client("fixture-admin")
        analyst = self.client("fixture-trainee")
        base, _, _ = self.prepare(admin)
        path = f"{base}/case"
        self.assertEqual(self.write(admin, path, {"template": "sign_in"}).status_code, 200)
        self.assertEqual(self.write(admin, f"{path}/close").status_code, 409)
        self.assertEqual(self.write(admin, f"{path}/confirm", {
            "confirmed": True, "verdict": "inconclusive", "impact": "unknown", "action": "Record a fixture follow-up.",
        }).status_code, 200)
        for user, role in [(ADMIN, "admin"), (TRAINEE, "analyst")]:
            self.assertEqual(admin.patch(f"{BASE}/members/{user}", headers=ORIGIN_HEADER,
                                         json={"role": role, "high_alert_reviewer": True}).status_code, 200)
        self.assertEqual(admin.patch(f"{BASE}/website-source/review-policy", headers=ORIGIN_HEADER,
                                     json={"minimum": 2}).status_code, 200)
        proposal = self.write(admin, f"{base}/review/proposal", {"action": "close", "reason": "Fixture test."}).json()
        approval = {"proposal_id": proposal["proposal_id"]}
        self.assertFalse(self.write(admin, f"{base}/review/approval", approval).json()["completed"])
        self.assertEqual(self.write(admin, f"{path}/close").status_code, 409)
        self.assertTrue(self.write(analyst, f"{base}/review/approval", approval).json()["completed"])
        self.assertEqual(self.write(admin, f"{path}/close").json()["status"], "closed")
        self.assertEqual(admin.get(base).json()["alert"]["disposition"], "close")
