import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from tools.file_triage.dashboard import ORIGIN, create_app
from tools.file_triage.scanner import CheckResult, inspect_fixture

HEADERS = {"Origin": ORIGIN, "Content-Type": "application/octet-stream"}
FIXTURE = Path(__file__).resolve().parents[1] / "tools/file_triage/fixtures/clock.pe.bin"


class TestLocalFileTriage(unittest.TestCase):
    def test_explicit_scan_returns_evidence(self):
        calls = []

        def inspect(data):
            calls.append(data)
            return [CheckResult("capa", "complete", "Observed test result.")]

        with TestClient(create_app(inspect), base_url=ORIGIN) as client:
            self.assertIn("Run file checks", client.get("/").text)
            self.assertEqual(calls, [])
            data = FIXTURE.read_bytes()
            response = client.post("/scan", headers=HEADERS, content=data)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(calls, [data])
        self.assertEqual(response.json()["checks"][0]["detail"], "Observed test result.")
        self.assertIn("does not prove", response.json()["limit"])

    def test_scan_rejects_unapproved_cross_origin_and_oversized_input(self):
        def must_not_run(_):
            raise AssertionError("Invalid input reached scanner")

        with TestClient(create_app(must_not_run), base_url=ORIGIN) as client:
            self.assertEqual(client.post("/scan", headers=HEADERS, content=b"not a fixture").status_code, 422)
            self.assertEqual(client.post("/scan", content=FIXTURE.read_bytes()).status_code, 403)
            self.assertEqual(client.post("/scan", headers=HEADERS, content=b"x" * 262145).status_code, 413)
            self.assertEqual(client.get("/", headers={"Host": "untrusted.test"}).status_code, 400)

    def test_direct_scanner_rejects_unknown_bytes_before_creating_files(self):
        with (
            patch("tools.file_triage.scanner.TemporaryDirectory") as temp_directory,
            self.assertRaisesRegex(ValueError, "Only the supplied clock fixture"),
        ):
            inspect_fixture(b"not a fixture")
        temp_directory.assert_not_called()

    def test_missing_tools_do_not_imply_clean_file(self):
        with patch.dict("os.environ", {"SENTINEL_TRIAGE_CAPA": "", "SENTINEL_TRIAGE_GHIDRA": ""}):
            with TestClient(create_app(), base_url=ORIGIN) as client:
                response = client.post("/scan", headers=HEADERS, content=FIXTURE.read_bytes())
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            [check["status"] for check in response.json()["checks"]],
            ["unavailable", "unavailable"],
        )
