"""Defensive alert grouping with only synthetic log records."""

from datetime import UTC, datetime, timedelta

import test_website_ingest as ingestion

ALERTS = f"{ingestion.BASE}/website-source/alerts"


class WebsiteAlertTests(ingestion.WebsiteFixture):
    def test_related_fixtures_form_one_review_with_all_evidence(self):
        admin = self.client("fixture-admin")
        source = self.connect(admin)
        when = (datetime.now(UTC) - timedelta(seconds=5)).isoformat()
        events = [self.sample(occurred_at=when) for _ in range(200)]
        self.assertEqual(self.deliver(source, events[:2]).status_code, 200)
        self.assertEqual(admin.get(ALERTS).json()["alerts"], [])
        for batch in (events[:100], events[100:], events[:100], events[100:]):
            self.assertEqual(self.deliver(source, batch).status_code, 200)
        alerts = admin.get(ALERTS).json()["alerts"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["event_count"], 200)
        path = f"{ALERTS}/{alerts[0]['id']}"
        observed = set()
        next_path = path
        for _ in range(4):
            detail = admin.get(next_path).json()
            observed.update(event["event_id"] for event in detail["events"])
            cursor = detail["next_after"]
            next_path = f"{path}?after={cursor}" if cursor else None
        self.assertIsNone(next_path)
        self.assertEqual(observed, {event["event_id"] for event in events})
        self.assertEqual(self.client("fixture-foreign").get(path).status_code, 404)
        foreign_path = path.replace(str(ingestion.FIRST), str(ingestion.SECOND))
        self.assertEqual(self.client("fixture-foreign").get(foreign_path).status_code, 404)
        self.assertEqual(admin.post(path, json={"status": "dismissed"}).status_code, 405)

    def test_unrelated_and_expired_activity_does_not_merge(self):
        admin = self.client("fixture-admin")
        source = self.connect(admin)
        now = datetime.now(UTC)
        current = now.isoformat()
        separate = (now - timedelta(minutes=5)).isoformat()
        events = [self.sample(occurred_at=current) for _ in range(3)]
        events += [self.sample(occurred_at=separate) for _ in range(4)]
        events += [self.sample(occurred_at=current, outcome="account_locked") for _ in range(5)]
        events += [self.sample(occurred_at=current, outcome=None) for _ in range(6)]
        events += [self.sample(occurred_at=(now - timedelta(minutes=16)).isoformat()) for _ in range(7)]
        events += [self.sample(occurred_at=(now + timedelta(minutes=1)).isoformat()) for _ in range(8)]
        self.assertEqual(self.deliver(source, events).status_code, 200)
        self.assertEqual(sorted(row["event_count"] for row in admin.get(ALERTS).json()["alerts"]), [3, 4, 5])

    def test_conflicting_batch_rolls_back_alert_evidence(self):
        admin = self.client("fixture-admin")
        source = self.connect(admin)
        when = datetime.now(UTC).isoformat()
        events = [self.sample(occurred_at=when) for _ in range(4)]
        self.assertEqual(self.deliver(source, events[:3]).status_code, 200)
        self.assertEqual(self.deliver(source, [events[3], {**events[0], "status": 403}]).status_code, 409)
        self.assertEqual(admin.get(ALERTS).json()["alerts"][0]["event_count"], 3)
