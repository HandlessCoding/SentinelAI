import tempfile
import unittest
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from backend.local_auth import ORIGIN, password_digest
from backend.main import create_app
from backend.models import Alert, Incident, PredictionBatch
from tools.file_triage.report import build_report
from tools.file_triage.scanner import CheckResult
from verification.incident_handoff import Attachment, _app_for_engine, table

PASSWORD = "test-only incident handoff"
SALT = bytes(range(16))


class IncidentFixtureHandoffTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1]))
        self.url = "sqlite:///" + str(Path(directory) / "incident.sqlite")
        self.engine = create_engine(self.url)
        self.addCleanup(lambda: self.engine.dispose())
        for model in (PredictionBatch, Incident, Alert):
            model.__table__.create(self.engine)
        table.create(self.engine)
        self.incident, self.other, self.alert, self.foreign = (uuid4() for _ in range(4))
        batch = PredictionBatch(
            id=uuid4(),
            idempotency_key="fixture",
            request_sha256="0" * 64,
            model_version="test",
            record_count=2,
            decision_threshold=0.5,
            prediction_timestamp=datetime.now(UTC),
        )
        with Session(self.engine) as db, db.begin():
            db.add(batch)
            db.add_all(
                [Incident(id=self.incident, title="Local"), Incident(id=self.other, title="Unrelated")]
            )
            db.flush()
            db.add_all(
                [
                    Alert(
                        id=self.alert,
                        batch_id=batch.id,
                        incident_id=self.incident,
                        record_index=0,
                        attack_probability=0.8,
                    ),
                    Alert(
                        id=self.foreign,
                        batch_id=batch.id,
                        incident_id=self.other,
                        record_index=1,
                        attack_probability=0.9,
                    ),
                ]
            )
        self.path = f"/incidents/{self.incident}/fixture-reports"
        generated = build_report(
            "clock.pe.bin",
            [
                CheckResult("capa", "complete", "Never persisted", ("GetTickCount",)),
                CheckResult("Ghidra", "failed", "Private diagnostic", ()),
            ],
        )
        checks = {
            check["tool"].lower(): {
                "outcome": check["outcome"],
                "symbol": next(iter(check["symbols"]), None),
            }
            for check in generated["checks"]
        }
        self.body = {
            "alert_id": str(self.alert),
            "confirmed": True,
            "report": {"version": "fixture-static-v1", "fixture": generated["fixture"], **checks},
        }

    def client(self, app=None, *, sign_in=False):
        if app is None:
            digest = password_digest(PASSWORD, SALT)
            auth = {
                "SENTINELAI_LOCAL_AUTH": "required",
                "SENTINELAI_LOCAL_PASSWORD_HASH": f"scrypt-v1:{SALT.hex()}:{digest.hex()}",
                "SENTINELAI_UPLOAD_JOBS": "disabled",
            }
            with patch.dict("os.environ", auth):
                app = _app_for_engine(self.engine, SimpleNamespace)
        client = self.enterContext(
            TestClient(app, base_url="http://127.0.0.1:8001", client=("127.0.0.1", 50000))
        )
        client.headers["Origin"] = ORIGIN
        if sign_in:
            self.assertEqual(client.post("/auth/login", json={"password": PASSWORD}).status_code, 200)
        return client

    def test_sign_in_and_existing_flagged_alert_membership_required(self):
        client = self.client()
        self.assertEqual(client.get("/incident-handoff").status_code, 401)
        self.assertEqual(client.post(self.path, json=self.body).status_code, 401)
        self.assertEqual(client.post("/auth/login", json={"password": PASSWORD}).status_code, 200)
        self.assertEqual(client.get("/incident-handoff").status_code, 200)
        self.assertIn(
            "frame-ancestors 'none'", client.get("/incident-handoff").headers["content-security-policy"]
        )
        self.assertEqual(
            client.post(
                self.path, json=self.body, headers={"Origin": "https://not-local.example"}
            ).status_code,
            403,
        )
        self.assertEqual(
            client.post(self.path, json=self.body | {"alert_id": str(self.foreign)}).status_code, 409
        )
        self.assertEqual(client.post(self.path, json=self.body | {"alert_id": str(uuid4())}).status_code, 409)
        self.assertEqual(client.get(self.path).json(), [])

    def test_confirmation_and_sanitized_fixture_contract(self):
        client = self.client(sign_in=True)
        for invalid in (False, "true", 1):
            self.assertEqual(client.post(self.path, json=self.body | {"confirmed": invalid}).status_code, 422)
        for fields in (
            {"path": "private-report-location"},
            {"fixture": "unrecognized.exe"},
            {"capa": {"outcome": "match", "symbol": "GetCurrentProcessId"}},
            {"ghidra": {"outcome": "failed", "symbol": "GetTickCount"}},
        ):
            invalid = self.body | {"report": self.body["report"] | fields}
            self.assertEqual(client.post(self.path, json=invalid).status_code, 422)
        self.assertEqual(client.get(self.path).json(), [])

    def test_attachment_replay_and_durable_audited_readback(self):
        client = self.client(sign_in=True)
        created = client.post(self.path, json=self.body)
        self.assertEqual(created.status_code, 201, created.text)
        self.assertEqual(created.headers["Cache-Control"], "no-store")
        data = created.json()
        self.assertEqual(data["attached_by"], "signed-in local analyst")
        self.assertIn("attached_at", data)
        self.assertEqual(data["report"], self.body["report"])
        self.assertNotIn("fingerprint", data)
        self.assertNotIn("Private diagnostic", created.text)
        replay = client.post(self.path, json=self.body)
        self.assertEqual(replay.status_code, 200)
        self.assertEqual(replay.json(), data)
        self.engine.dispose()
        self.engine = create_engine(self.url)
        reopened = self.client(sign_in=True)
        self.assertEqual(reopened.get(self.path).json(), [data])
        self.assertEqual(reopened.get(f"/incidents/{self.other}/fixture-reports").json(), [])

    def test_audit_preserves_naive_server_utc_and_converts_aware_utc_plus_three(self):
        naive = datetime(2026, 12, 8, 11, 27, 31)
        expected = datetime(2026, 12, 8, 11, 27, 31, tzinfo=UTC)
        aware = datetime(2026, 12, 8, 14, 27, 31, tzinfo=timezone(timedelta(hours=3)))
        self.assertEqual(Attachment.audit_timestamp_is_utc(naive), expected)
        self.assertEqual(Attachment.audit_timestamp_is_utc(aware), expected)

    def test_normal_application_leaves_the_route_unmounted(self):
        client = self.client(create_app(SimpleNamespace))
        self.assertEqual(client.get("/incident-handoff").status_code, 404)

    def test_preview_refuses_disabled_authentication(self):
        with self.assertRaisesRegex(RuntimeError, "localhost analyst sign-in"):
            _app_for_engine(self.engine, SimpleNamespace)
