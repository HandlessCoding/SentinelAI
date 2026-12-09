"""Exercise the standalone flagged fixture authorization boundary."""

import asyncio
import unittest
from pathlib import Path
from threading import Event
from unittest.mock import Mock

from fastapi.testclient import TestClient
from httpx import ASGITransport, AsyncClient

from tools.file_triage.scanner import CheckResult
from tools.flagged_file_triage.dashboard import ORIGIN, create_app

FIXTURES = Path(__file__).resolve().parents[1] / "tools/file_triage/fixtures"
HEADERS = {"Origin": ORIGIN, "Content-Type": "application/octet-stream"}
CLOCK = (FIXTURES / "clock.pe.bin").read_bytes()
PROCESS = (FIXTURES / "process.pe.bin").read_bytes()


class TestFlaggedFileTriage(unittest.TestCase):
    def setUp(self):
        self.complete = [
            CheckResult("capa", "complete", "Fixture rules checked.", ("GetTickCount",)),
            CheckResult("Ghidra", "complete", "Fixture imports checked.", ("GetTickCount",)),
        ]
        self.scanner = Mock(return_value=self.complete)
        self.client = self.enterContext(TestClient(create_app(self.scanner), base_url=ORIGIN))

    def run_check(self, alert="fixture-clock-alert", content=CLOCK, headers=HEADERS):
        return self.client.post(f"/checks/{alert}", content=content, headers=headers)

    def test_loading_the_page_or_alert_never_starts_file_checks(self):
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertEqual(self.client.get("/checks/fixture-clock-alert").status_code, 405)
        self.scanner.assert_not_called()

    def test_only_explicit_exact_match_runs_and_repeat_returns_same_result(self):
        first = self.run_check()
        retry = self.run_check()
        self.assertEqual((first.status_code, retry.status_code), (201, 200))
        self.assertFalse(first.json()["replayed"])
        self.assertTrue(first.json()["complete"])
        self.assertTrue(retry.json()["replayed"])
        self.assertEqual(first.json()["report"], retry.json()["report"])
        self.assertEqual(first.json()["report"]["fixture"], "clock.pe.bin")
        self.assertIn("no-store", retry.headers["Cache-Control"])
        self.scanner.assert_called_once_with(CLOCK)

    def test_blocked_alerts_and_files_never_call_scanner(self):
        for alert, content, expected in (
            ("fixture-unflagged-alert", CLOCK, 403),
            ("fixture-no-file-alert", CLOCK, 403),
            ("unknown", CLOCK, 404),
            ("fixture-clock-alert", PROCESS, 422),
            ("fixture-clock-alert", b"not a fixture", 422),
            ("fixture-clock-alert", CLOCK + b"x", 422),
            ("fixture-clock-alert", b"x" * (256 * 1024 + 1), 413),
        ):
            with self.subTest(alert=alert, expected=expected):
                self.assertEqual(self.run_check(alert, content).status_code, expected)
        self.scanner.assert_not_called()

    def test_origin_and_media_type_are_required(self):
        self.assertEqual(
            self.run_check(headers={"Content-Type": "application/octet-stream"}).status_code, 403
        )
        self.assertEqual(
            self.run_check(headers=HEADERS | {"Origin": "https://outside.example"}).status_code, 403
        )
        self.assertEqual(self.run_check(headers=HEADERS | {"Host": "example.org"}).status_code, 400)
        self.assertEqual(
            self.run_check(headers=HEADERS | {"Content-Type": "application/json"}).status_code, 415
        )
        self.scanner.assert_not_called()

    def test_wrong_bytes_do_not_read_even_an_existing_result(self):
        self.assertEqual(self.run_check().status_code, 201)
        rejected = self.run_check(content=PROCESS)
        self.assertEqual(rejected.status_code, 422)
        self.assertNotIn("report", rejected.json())
        self.scanner.assert_called_once_with(CLOCK)

    def test_incomplete_tool_run_and_failure_can_be_explicitly_retried(self):
        self.scanner.side_effect = [
            [CheckResult("capa", "failed", "Did not complete.")],
            RuntimeError("private test marker"),
            self.complete,
        ]
        incomplete = self.run_check()
        self.assertEqual(incomplete.status_code, 201)
        self.assertFalse(incomplete.json()["complete"])
        self.assertEqual(incomplete.json()["report"]["checks"][0]["outcome"], "failed")
        failure = self.run_check()
        self.assertEqual(failure.status_code, 503)
        self.assertNotIn("private test marker", failure.text)
        self.assertEqual(self.run_check().status_code, 201)
        self.assertEqual(self.run_check().status_code, 200)
        self.assertEqual(self.scanner.call_count, 3)


class TestConcurrentFlaggedChecks(unittest.IsolatedAsyncioTestCase):
    async def test_in_flight_scan_rejects_a_second_request_without_running_tools_again(self):
        started, release = Event(), Event()

        def controlled_scan(_):
            started.set()
            if not release.wait(3):
                raise RuntimeError("Timed out waiting for the concurrent test request.")
            return [CheckResult(name, "complete", "Fixture checked.") for name in ("capa", "Ghidra")]

        scanner = Mock(side_effect=controlled_scan)
        transport = ASGITransport(app=create_app(scanner))
        async with AsyncClient(transport=transport, base_url=ORIGIN) as client:
            path = "/checks/fixture-clock-alert"
            first = asyncio.create_task(client.post(path, content=CLOCK, headers=HEADERS))
            try:
                self.assertTrue(await asyncio.to_thread(started.wait, 3))
                second = await client.post(path, content=CLOCK, headers=HEADERS)
                self.assertEqual(second.status_code, 409)
            finally:
                release.set()
                self.assertEqual((await first).status_code, 201)
            self.assertTrue((await client.post(path, content=CLOCK, headers=HEADERS)).json()["replayed"])
        scanner.assert_called_once_with(CLOCK)
