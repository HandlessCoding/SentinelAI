"""Use only synthetic events and a database-backed fake mailbox."""

from datetime import UTC, datetime

from backend.local_auth import ORIGIN
from backend.main import create_app
from backend.models import WebsiteNotice
import test_website_ingest as ingest
from test_workspace_api import ADMIN, BASE, FOREIGN, SECOND, TRAINEE, resolve_test_account

PAGE = f"{BASE}/website-source/notices"
ORIGIN_HEADER = {"Origin": ORIGIN}


class NoticeTests(ingest.WebsiteFixture):
    blocked_accounts = frozenset()

    def make_app(self):
        return create_app(lambda: None, workspace_identity=resolve_test_account,
                          website_test_inbox=lambda account: account not in self.blocked_accounts)

    def grant(self, admin, user, role="analyst", eligible=True):
        result = admin.patch(f"{BASE}/members/{user}", headers=ORIGIN_HEADER,
                             json={"role": role, "high_alert_reviewer": eligible})
        self.assertEqual(result.status_code, 200)

    def configure(self, client, *accounts):
        return client.put(f"{PAGE}/recipients", headers=ORIGIN_HEADER,
                          json={"accounts": [str(account) for account in accounts]})

    def test_first_high_only_idempotent_scoped_and_evidence_free(self):
        admin = self.client("fixture-admin")
        other = self.client("fixture-trainee")
        foreign = self.client("fixture-foreign")
        self.grant(admin, ADMIN, "admin")
        self.grant(admin, TRAINEE)
        self.assertEqual(self.configure(admin, ADMIN, FOREIGN).status_code, 409)
        self.assertEqual(self.configure(admin, ADMIN, ADMIN).status_code, 409)
        self.assertEqual(self.configure(other, ADMIN).status_code, 403)
        self.assertEqual(self.configure(admin, ADMIN, TRAINEE).status_code, 200)
        source = self.connect(admin)
        when = datetime.now(UTC).isoformat()
        rows = [self.sample(occurred_at=when) for _ in range(4)]
        self.assertEqual(self.deliver(source, rows[:2]).status_code, 200)
        self.assertEqual(admin.get(f"{PAGE}/inbox").json(), [])
        self.assertEqual(self.deliver(source, rows[2:3]).status_code, 200)
        self.assertEqual(self.deliver(source, rows).status_code, 200)
        self.assertEqual(self.deliver(source, rows).json(), {"accepted": 0, "duplicates": 4})
        self.assertEqual(self.count(WebsiteNotice), 2)
        for client in (admin, other):
            messages = client.get(f"{PAGE}/inbox").json()
            self.assertEqual(len(messages), 1)
            self.assertEqual(set(messages[0]), {"title", "href"})
            self.assertTrue(messages[0]["href"].startswith(f"/workspace.html?id={ingest.FIRST}&alert="))
            self.assertNotIn("invalid_credentials", str(messages))
        self.assertEqual(foreign.get(f"{PAGE}/inbox").status_code, 404)
        self.assertEqual(foreign.get(f"{PAGE.replace(str(ingest.FIRST), str(SECOND))}/inbox").json(), [])

    def test_failure_is_visible_and_retry_rechecks_permissions(self):
        admin = self.client("fixture-admin")
        self.grant(admin, ADMIN, "admin")
        self.grant(admin, TRAINEE)
        self.assertEqual(self.configure(admin, ADMIN, TRAINEE).status_code, 200)
        self.blocked_accounts = {ADMIN, TRAINEE}
        when = datetime.now(UTC).isoformat()
        rows = [self.sample(occurred_at=when) for _ in range(3)]
        self.assertEqual(self.deliver(self.connect(admin), rows).status_code, 200)
        self.assertEqual(len(admin.get(f"{BASE}/website-source/alerts").json()["alerts"]), 1)
        self.assertEqual(admin.get(f"{PAGE}/inbox").json(), [])
        self.assertEqual({row["state"] for row in admin.get(f"{PAGE}/deliveries").json()}, {"failed"})
        self.grant(admin, TRAINEE, "trainee", eligible=False)
        self.blocked_accounts = set()
        for _ in range(2):
            self.assertEqual(admin.post(f"{PAGE}/retry", headers=ORIGIN_HEADER).status_code, 200)
        self.assertEqual({row["state"] for row in admin.get(f"{PAGE}/deliveries").json()}, {"delivered", "cancelled"})
        self.assertEqual(len(admin.get(f"{PAGE}/inbox").json()), 1)
        self.assertEqual(self.client("fixture-trainee").get(f"{PAGE}/inbox").json(), [])
