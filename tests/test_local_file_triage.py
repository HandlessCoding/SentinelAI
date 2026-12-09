import json
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from tools.file_triage.dashboard import ORIGIN, create_app
from tools.file_triage.scanner import (
    CheckResult,
    _capa_symbols,
    _ghidra_symbols,
    _inspect_capa,
    _inspect_ghidra,
    inspect_fixture,
)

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
            self.assertRaisesRegex(ValueError, "Only the three supplied fixtures"),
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

    def test_report_distinguishes_evidence_and_uncertainty(self):
        cases = (
            ("clock.pe.bin", "GetTickCount", "complete", ["match", "match"], 2),
            ("process.pe.bin", "GetCurrentProcessId", "failed", ["match", "failed"], 1),
            ("constant.pe.bin", None, "complete", ["no_match", "no_match"], 0),
        )
        for filename, symbol, ghidra_status, outcomes, count in cases:
            with self.subTest(fixture=filename):
                symbols = (symbol,) if symbol else ()
                ghidra_symbols = symbols if ghidra_status == "complete" else ()
                checks = [
                    CheckResult("capa", "complete", "Rule results.", symbols),
                    CheckResult("Ghidra", ghidra_status, "Symbol results.", ghidra_symbols),
                ]
                with TestClient(create_app(lambda _: checks), base_url=ORIGIN) as client:
                    response = client.post(
                        "/scan", headers=HEADERS, content=FIXTURE.with_name(filename).read_bytes()
                    )
                self.assertEqual(response.status_code, 200)
                report = response.json()
                self.assertEqual(report["fixture"], filename)
                self.assertEqual([check["outcome"] for check in report["checks"]], outcomes)
                self.assertEqual(len(report["observed"]), count)
                self.assertEqual(len(report["inferred"]), int(bool(symbol)))
                if symbol:
                    self.assertEqual(
                        report["inferred"][0]["references"], [item["id"] for item in report["observed"]]
                    )
                    self.assertIn("may call", report["inferred"][0]["text"])
                if ghidra_status == "failed":
                    self.assertIn("Ghidra did not complete; its evidence is unknown.", report["unverified"])
                self.assertIn("local reporter is not enabled", report["rea"])

    def test_capa_parser_preserves_positive_and_empty_results(self):
        output = json.dumps({"rules": {"fixture imports GetCurrentProcessId": {"matches": [[0, {}]]}}})
        self.assertEqual(_capa_symbols(output), ("GetCurrentProcessId",))
        self.assertEqual(_capa_symbols('{"rules": {}}'), ())
        for malformed in (
            "{}",
            '{"rules":{"unexpected":{"matches":[1]}}}',
            '{"rules":{"fixture imports GetTickCount":{"matches":[]}}}',
        ):
            with self.subTest(output=malformed), self.assertRaises(ValueError):
                _capa_symbols(malformed)

    def test_ghidra_parser_requires_both_known_rows(self):
        self.assertEqual(_ghidra_symbols("GetTickCount=true\nGetCurrentProcessId=false\n"), ("GetTickCount",))
        self.assertEqual(_ghidra_symbols("GetTickCount=false\nGetCurrentProcessId=false\n"), ())
        for malformed in ("GetTickCount=false", "GetTickCount=false\nGetCurrentProcessId=unknown\n"):
            with self.subTest(output=malformed), self.assertRaises(ValueError):
                _ghidra_symbols(malformed)

    def test_native_adapters_keep_json_and_skip_ghidra_autoanalysis(self):
        tool = Path("/trusted/tool")
        with (
            patch("tools.file_triage.scanner._configured_tool", return_value=tool),
            patch("tools.file_triage.scanner._run", return_value='{"rules": {}}') as run,
            patch.object(Path, "read_text", return_value="GetTickCount=true\nGetCurrentProcessId=false\n"),
        ):
            self.assertEqual(_inspect_capa(FIXTURE, FIXTURE.parent).status, "complete")
            self.assertEqual(_inspect_ghidra(FIXTURE, FIXTURE.parent).symbols, ("GetTickCount",))
        capa_call, ghidra_call = run.call_args_list
        self.assertIn("-j", capa_call.args)
        self.assertEqual(capa_call.kwargs["timeout"], 30)
        self.assertIn("-noanalysis", ghidra_call.args)
        self.assertEqual(ghidra_call.kwargs["timeout"], 90)
