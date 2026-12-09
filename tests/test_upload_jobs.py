"""Verify resumable uploads through the API with a disposable database."""

import csv
import os
import unittest
from io import StringIO
from types import SimpleNamespace
from unittest.mock import Mock, patch
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from backend.database import get_session
from backend.main import create_app
from backend.models import UploadChunk, UploadJob
from backend.request_limits import MAX_JSON_BYTES
from backend.schemas import example_record
from backend.upload_job_worker import process_next
from backend.upload_jobs import MAX_CHUNK_BYTES
from test_local_auth import ORIGIN, PASSWORD, password_verifier


class UploadJobTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = password_verifier()

    def setUp(self):
        self.engine = create_engine(
            "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool, hide_parameters=True,
        )
        self.addCleanup(self.engine.dispose)
        UploadJob.__table__.create(self.engine)
        UploadChunk.__table__.create(self.engine)
        self.path = f"/upload-jobs/{uuid4()}"
        self.headers = {"Origin": ORIGIN}
        self.create_body = {"source_digest": "a" * 64, "csv_framing": "v2"}

    def open_client(self, mode="enabled", auth="required"):
        config = {
            "SENTINELAI_UPLOAD_JOBS": mode,
            "SENTINELAI_LOCAL_AUTH": auth,
            "SENTINELAI_LOCAL_PASSWORD_HASH": self.verifier if auth == "required" else "",
        }
        with patch.dict(os.environ, config):
            os.environ.pop("SENTINELAI_ANALYST_ORIGIN", None)
            app = create_app(lambda: SimpleNamespace())

        def test_session():
            with Session(self.engine, expire_on_commit=False) as session:
                yield session

        app.dependency_overrides[get_session] = test_session
        return TestClient(app, base_url="http://127.0.0.1:8001", client=("127.0.0.1", 49152))

    def authenticated_client(self):
        http = self.enterContext(self.open_client())
        login = http.post("/auth/login", json={"password": PASSWORD}, headers=self.headers)
        self.assertEqual(login.status_code, 200)
        return http

    def test_disabled_and_required_auth(self):
        with self.open_client("disabled", auth="disabled") as http:
            self.assertEqual(http.put(self.path).status_code, 404)
        with self.assertRaisesRegex(ValueError, "require enabled analyst authentication"):
            self.open_client(auth="disabled")
        with self.open_client() as http:
            self.assertEqual(http.put(self.path, json=self.create_body, headers=self.headers).status_code, 401)
            self.assertEqual(http.get("/upload-jobs/active").status_code, 401)
            self.assertEqual(http.post(f"{self.path}/discard", headers=self.headers).status_code, 401)
        http = self.authenticated_client()
        self.assertEqual(http.put(self.path).status_code, 403)
        self.assertEqual(http.post(f"{self.path}/discard", headers={"Origin": "https://elsewhere.invalid"})
                         .status_code, 403)

    def test_queues_contiguously_and_seals_idempotently(self):
        http = self.authenticated_client()
        expected = {
            "job_id": self.path.rsplit("/", 1)[1], "status": "uploading", "chunk_count": 0, "record_count": 0,
            "chunk_byte_limit": MAX_CHUNK_BYTES,
        }
        created = http.put(self.path, json=self.create_body, headers=self.headers)
        self.assertEqual(created.status_code, 201)
        self.assertEqual(created.json(), expected)
        self.assertEqual(http.put(self.path, json=self.create_body, headers=self.headers).status_code, 200)
        self.assertEqual(http.put(self.path, json={"source_digest": "b" * 64}, headers=self.headers).status_code, 409)
        self.assertEqual(http.get(self.path).headers["Cache-Control"], "no-store")
        body = {"records": [{**example_record, "id": "ignored metadata"}]}
        self.assertEqual(http.put(f"{self.path}/chunks/2", json=body, headers=self.headers).status_code, 409)
        saved = http.put(f"{self.path}/chunks/1", json=body, headers=self.headers)
        self.assertEqual(saved.status_code, 201)
        expected.update(chunk_count=1, record_count=1)
        self.assertEqual(saved.json(), expected)
        body["records"][0]["id"] = "changed metadata is still ignored"
        replay = http.put(f"{self.path}/chunks/1", json=body, headers=self.headers)
        self.assertEqual(replay.status_code, 200)
        self.assertEqual(replay.json(), expected)
        self.assertEqual(http.put(f"{self.path}/finish", json={"chunk_count": 2}, headers=self.headers).status_code, 409)
        self.assertEqual(http.put(f"{self.path}/chunks/2", json=body, headers=self.headers).status_code, 201)
        for _ in range(2):
            sealed = http.put(f"{self.path}/finish", json={"chunk_count": 2}, headers=self.headers)
            self.assertEqual(sealed.status_code, 200)
            self.assertEqual(sealed.json(), {**expected, "status": "sealed", "chunk_count": 2, "record_count": 2})
        self.assertEqual(http.put(f"{self.path}/chunks/2", json=body, headers=self.headers).status_code, 200)
        self.assertEqual(http.put(f"{self.path}/chunks/3", json=body, headers=self.headers).status_code, 409)
        body["records"][0]["service"] = "different"
        self.assertEqual(http.put(f"{self.path}/chunks/2", json=body, headers=self.headers).status_code, 409)

        with self.open_client() as restarted:
            restarted.post("/auth/login", json={"password": PASSWORD}, headers=self.headers).raise_for_status()
            self.assertEqual(restarted.get(self.path).json(), sealed.json())
        with Session(self.engine) as db:
            stored = db.get(UploadChunk, (UUID(self.path.rsplit("/", 1)[1]), 1))
            self.assertEqual(stored.records, [example_record])
            self.assertEqual(stored.status, "queued")

    def test_rejects_invalid_record_or_request_without_advancing(self):
        http = self.authenticated_client()
        http.put(self.path, json=self.create_body, headers=self.headers).raise_for_status()
        chunk = f"{self.path}/chunks/1"
        for body in ({"records": [{}]}, {"records": [example_record] * 101}):
            self.assertEqual(http.put(chunk, json=body, headers=self.headers).status_code, 422)
        invalid = http.put(chunk, json={"records": [{**example_record, "private-name": "private value"}]},
                           headers=self.headers)
        self.assertEqual(invalid.status_code, 422)
        self.assertNotIn("private", invalid.text)
        oversized = http.put(
            chunk, content=b" " * (MAX_JSON_BYTES + 1), headers={**self.headers, "Content-Type": "application/json"},
        )
        self.assertEqual(oversized.status_code, 413)
        self.assertEqual(http.put(f"{self.path}/chunks/0", json={"records": [example_record]},
                                  headers=self.headers).status_code, 422)
        bad_id = http.get("/upload-jobs/invalid-job-id")
        self.assertEqual(bad_id.status_code, 422)
        self.assertNotIn("invalid-job-id", bad_id.text)
        self.assertEqual(http.get(f"/upload-jobs/{uuid4()}").status_code, 404)
        self.assertEqual(http.get(self.path).json()["record_count"], 0)

    def test_resume_keeps_legacy_csv_framing_even_when_new_client_requests_v2(self):
        http = self.authenticated_client()
        legacy = http.put(self.path, json={"source_digest": "a" * 64}, headers=self.headers)
        self.assertEqual(legacy.json()["chunk_byte_limit"], MAX_JSON_BYTES)
        http.put(f"{self.path}/chunks/1", json={"records": [example_record]}, headers=self.headers).raise_for_status()
        resumed = http.put(self.path, json=self.create_body, headers=self.headers)
        self.assertEqual(resumed.status_code, 200)
        self.assertEqual((resumed.json()["chunk_byte_limit"], resumed.json()["chunk_count"]), (MAX_JSON_BYTES, 1))
        rejected = http.put(
            f"{self.path}/csv-chunks/2", content=b"x" * (MAX_JSON_BYTES + 1),
            headers={**self.headers, "Content-Type": "text/csv"},
        )
        self.assertEqual(rejected.status_code, 413)
        self.assertEqual(http.get(self.path).json()["chunk_count"], 1)

    def test_scores_before_sealing_and_recovers_only_the_failed_chunk(self):
        http = self.authenticated_client()
        http.put(self.path, json=self.create_body, headers=self.headers).raise_for_status()
        first = f"{self.path}/chunks/1"
        second = f"{self.path}/chunks/2"
        body = {"records": [example_record]}
        http.put(first, json=body, headers=self.headers).raise_for_status()
        http.put(second, json=body, headers=self.headers).raise_for_status()
        model = Mock(model_version="fixture", decision_threshold=0.5)
        result = [{"label": 0, "classification": "normal", "attack_probability": 0.1}]
        model.predict.side_effect = [result, RuntimeError("private detail"), result]
        with Session(self.engine) as db:
            self.assertTrue(process_next(db, model))
        with Session(self.engine) as db, self.assertLogs("backend.upload_job_worker", "WARNING"):
            self.assertTrue(process_next(db, model))
        progress = http.get(f"{self.path}/progress").json()
        self.assertEqual((progress["status"], progress["scored_records"], progress["failed_chunks"]),
                         ("uploading", 1, [2]))
        failure = http.get(second).json()
        self.assertEqual(failure["failure_code"], "scoring_failed")
        self.assertNotIn("records", failure)
        for _ in range(2):
            retry = http.post(f"{second}/retry", headers=self.headers)
            self.assertEqual(retry.json()["status"], "queued")
        with Session(self.engine) as db:
            self.assertTrue(process_next(db, model))
            self.assertFalse(process_next(db, model))
        self.assertEqual(model.predict.call_count, 3)
        self.assertEqual(http.get(first).json()["predictions"], [])
        self.assertEqual(http.get(second).json()["predictions"], [])
        self.assertEqual(http.get(f"{self.path}/progress").json()["scored_records"], 2)
        self.assertEqual(http.put(first, json=body, headers=self.headers).status_code, 200)

    def test_active_slot_blocks_other_uploads_until_discard_and_preserves_findings(self):
        http = self.authenticated_client()
        other_path = f"/upload-jobs/{uuid4()}"
        self.assertIsNone(http.get("/upload-jobs/active").json()["upload"])
        http.put(self.path, json=self.create_body, headers=self.headers).raise_for_status()
        body = {"records": [example_record, example_record]}
        first = f"{self.path}/chunks/1"
        second = f"{self.path}/chunks/2"
        http.put(first, json=body, headers=self.headers).raise_for_status()
        http.put(second, json=body, headers=self.headers).raise_for_status()
        self.assertEqual(http.get("/upload-jobs/active").json()["upload"]["chunk_count"], 2)
        self.assertEqual(http.put(other_path, json=self.create_body, headers=self.headers).status_code, 409)
        flagged = {"label": 1, "classification": "suspected_attack", "attack_probability": 0.9}
        model = SimpleNamespace(model_version="fixture", decision_threshold=0.5,
                                predict=lambda _: [{"label": 0}, flagged])
        with Session(self.engine) as db:
            self.assertTrue(process_next(db, model))
        for _ in range(2):
            discarded = http.post(f"{self.path}/discard", headers=self.headers)
            self.assertEqual(discarded.json()["status"], "discarded")
        self.assertEqual(http.get(first).json()["predictions"], [{**flagged, "record_number": 2}])
        self.assertEqual(http.get(second).status_code, 404)
        self.assertEqual(http.put(second, json=body, headers=self.headers).status_code, 409)
        self.assertEqual(http.put(other_path, json=self.create_body, headers=self.headers).status_code, 201)

    def test_sealing_keeps_slot_until_scoring_finishes(self):
        http = self.authenticated_client()
        http.put(self.path, json=self.create_body, headers=self.headers).raise_for_status()
        http.put(f"{self.path}/chunks/1", json={"records": [example_record]}, headers=self.headers).raise_for_status()
        sealed = http.put(f"{self.path}/finish", json={"chunk_count": 1}, headers=self.headers)
        self.assertEqual(sealed.json()["status"], "sealed")
        self.assertIsNotNone(http.get("/upload-jobs/active").json()["upload"])
        model = SimpleNamespace(model_version="fixture", decision_threshold=0.5,
                                predict=lambda _: [{"label": 0}])
        with Session(self.engine) as db:
            self.assertTrue(process_next(db, model))
        self.assertEqual(http.get(self.path).json()["status"], "complete")
        self.assertIsNone(http.get("/upload-jobs/active").json()["upload"])
        self.assertEqual(http.post(f"{self.path}/discard", headers=self.headers).status_code, 409)

    def test_csv_chunk_accepts_more_than_preview_limit_and_rejects_row_and_byte_overflow(self):
        http = self.authenticated_client()
        http.put(self.path, json=self.create_body, headers=self.headers).raise_for_status()
        path = f"{self.path}/csv-chunks/1"
        headers = {**self.headers, "Content-Type": "text/csv"}
        fixture = StringIO()
        writer = csv.DictWriter(fixture, fieldnames=[*example_record, "id"], lineterminator="\n")
        writer.writeheader()
        writer.writerows([{**example_record, "id": "x" * 30_000}] * 100)
        accepted = fixture.getvalue()
        self.assertGreater(len(accepted), MAX_JSON_BYTES)
        writer.writerow(example_record)
        with patch("backend.csv_uploads.validated_batch") as validate:
            self.assertEqual(http.put(path, content=fixture.getvalue(), headers=headers).status_code, 413)
            validate.assert_not_called()
        self.assertEqual(http.put(path, content=b"x" * (MAX_CHUNK_BYTES + 1), headers=headers).status_code, 413)
        self.assertEqual(http.post("/csv/preview", content=accepted, headers=headers).status_code, 413)
        result = http.put(path, content=accepted, headers=headers)
        self.assertEqual(result.status_code, 201, result.text)
        self.assertEqual(result.json()["record_count"], 100)
