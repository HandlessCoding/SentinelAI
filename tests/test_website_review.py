"""Verify high alert review via isolated company accounts and PostgreSQL."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.local_auth import ORIGIN
from backend.models import WebsiteReviewAudit
import test_website_ingest as ingestion
from test_workspace_api import ADMIN, BASE, SECOND, TRAINEE

ORIGIN_HEADER = {"Origin": ORIGIN}
POLICY = f"{BASE}/website-source/review-policy"
ALERTS = f"{BASE}/website-source/alerts"


class WebsiteReviewTests(ingestion.WebsiteFixture):
    def set_minimum(self, client, minimum):
        return client.patch(POLICY, json={"minimum": minimum}, headers=ORIGIN_HEADER)

    def set_role(self, admin, user, role, reviewer):
        result = admin.patch(f"{BASE}/members/{user}", headers=ORIGIN_HEADER,
                             json={"role": role, "high_alert_reviewer": reviewer})
        self.assertEqual(result.status_code, 200)

    def open_alert(self, admin):
        source = self.connect(admin)
        occurred_at = datetime.now(UTC).isoformat()
        self.assertEqual(self.deliver(source, [self.sample(occurred_at=occurred_at) for _ in range(3)]).status_code, 200)
        return f"{ALERTS}/{admin.get(ALERTS).json()['alerts'][0]['id']}/review"

    def propose(self, client, path, action):
        return client.post(f"{path}/proposal", headers=ORIGIN_HEADER,
                           json={"action": action, "reason": "Synthetic analyst reasoning."})

    def vote(self, client, path, proposal_id):
        return client.post(f"{path}/approval", headers=ORIGIN_HEADER, json={"proposal_id": proposal_id})

    def test_tenant_origin_and_trainee_boundaries(self):
        admin, trainee, foreign = [self.client(f"fixture-{identity}") for identity in ("admin", "trainee", "foreign")]
        for invalid in [0, 11, "2", True]:
            self.assertEqual(self.set_minimum(admin, invalid).status_code, 422)
        self.assertEqual(self.set_minimum(trainee, 1).status_code, 403)
        self.assertEqual(admin.patch(POLICY, json={"minimum": 2}).status_code, 403)
        path = self.open_alert(admin)
        self.assertEqual(foreign.get(path).status_code, 404)
        self.assertEqual(foreign.get(path.replace(str(ingestion.FIRST), str(SECOND))).status_code, 404)
        self.assertEqual(trainee.post(f"{path}/notes", headers=ORIGIN_HEADER, json={"text": "A fixture note."}).status_code, 204)
        pending = self.propose(trainee, path, "dismiss").json()
        self.assertEqual(self.vote(trainee, path, pending["proposal_id"]).status_code, 403)
        self.assertEqual(self.propose(trainee, path, "close").status_code, 403)
        self.assertEqual(admin.get(path).json()["notes"][0]["text"], "A fixture note.")
        self.assertFalse(admin.get(path).json()["completed"])

    def test_floor_replacement_revocation_and_concurrent_distinct_approval(self):
        admin, other = self.client("fixture-admin"), self.client("fixture-trainee")
        self.set_role(admin, ADMIN, "admin", True)
        self.set_role(admin, TRAINEE, "analyst", True)
        self.assertEqual(self.set_minimum(admin, 2).status_code, 200)
        path = self.open_alert(admin)
        self.assertEqual(self.set_minimum(admin, 1).status_code, 200)
        first = self.propose(admin, path, "close").json()
        self.assertEqual(first["required"], 2)
        self.assertEqual(self.vote(admin, path, first["proposal_id"]).json()["approvals"], 1)
        self.assertFalse(self.vote(admin, path, first["proposal_id"]).json()["completed"])
        second = self.propose(admin, path, "downgrade").json()
        self.assertEqual(second["approvals"], 0)
        self.assertEqual(self.vote(admin, path, first["proposal_id"]).status_code, 409)
        self.assertEqual(self.vote(other, path, second["proposal_id"]).json()["approvals"], 1)
        self.set_role(admin, TRAINEE, "analyst", False)
        self.assertEqual(admin.get(path).json()["approvals"], 0)
        self.assertEqual(self.vote(other, path, second["proposal_id"]).status_code, 403)
        self.set_role(admin, TRAINEE, "analyst", True)
        self.assertEqual(admin.get(path).json()["approvals"], 0)
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda client: self.vote(client, path, second["proposal_id"]), [admin, other]))
        self.assertEqual(sorted(result.json()["approvals"] for result in outcomes), [1, 2])
        complete = admin.get(path).json()
        self.assertTrue(complete["completed"])
        self.assertEqual(complete["action"], "downgrade")
        self.assertEqual(self.vote(admin, path, second["proposal_id"]).status_code, 200)
        self.set_role(admin, TRAINEE, "analyst", False)
        self.assertEqual(admin.get(path).json()["approvals"], 2)
        with Session(self.engine) as db:
            final = db.scalars(select(WebsiteReviewAudit).where(WebsiteReviewAudit.kind == "completed")).one()
            self.assertEqual(final.detail["required"], 2)
