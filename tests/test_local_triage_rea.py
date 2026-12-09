import os
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from fastapi.testclient import TestClient

from tools.file_triage.dashboard import ORIGIN, app_from_args, create_app
from tools.file_triage.rea import corroborated_findings
from tools.file_triage.scanner import CheckResult

HEADERS = {"Origin": ORIGIN, "Content-Type": "application/octet-stream"}
FIXTURE = Path(__file__).resolve().parents[1] / "tools/file_triage/fixtures/clock.pe.bin"
CAPA_ID = "capa:GetTickCount"
GHIDRA_ID = "ghidra:GetTickCount"
MATCH = CheckResult("capa", "complete", "Fixture rule matched.", ("GetTickCount",))


def scan(checks, reporter=None):
    with TestClient(create_app(lambda _: checks, reporter=reporter), base_url=ORIGIN) as client:
        response = client.post("/scan", headers=HEADERS, content=FIXTURE.read_bytes())
    response.raise_for_status()
    return response.json()


class TestLocalTriageReporter(unittest.TestCase):
    @patch.dict(os.environ, {"SENTINEL_TRIAGE_CAPA": "", "SENTINEL_TRIAGE_GHIDRA": ""})
    def test_launch_requires_explicit_opt_in(self):
        expected = {"fixture": "clock.pe.bin", "observed": [], "inferred": []}
        for args, status in (
            ([], "local reporter is not enabled"),
            (["--local-reporter"], "No findings selected"),
        ):
            with self.subTest(args=args), TestClient(app_from_args(args), base_url=ORIGIN) as client:
                response = client.post("/scan", headers=HEADERS, content=FIXTURE.read_bytes())
                response.raise_for_status()
                report = response.json()
                self.assertEqual({key: report[key] for key in expected}, expected)
                self.assertEqual(report["rea_findings"], [])
                self.assertIn(status, report["rea"])

    def test_built_in_reporter_selects_only_the_corroborated_canonical_finding(self):
        checks = [
            CheckResult("capa", "complete", "Tracked imports.", ("GetCurrentProcessId", "GetTickCount")),
            CheckResult("Ghidra", "complete", "Tracked imports.", ("GetTickCount",)),
        ]
        report = scan(checks, corroborated_findings)
        self.assertEqual(len(report["inferred"]), 2)
        self.assertEqual(report["rea_findings"], [report["inferred"][0]])
        self.assertEqual(report["rea_findings"][0]["references"], [CAPA_ID, GHIDRA_ID])
        self.assertEqual(scan(checks, corroborated_findings), report)
        reversed_report = scan(checks[::-1], corroborated_findings)
        self.assertEqual(reversed_report["rea_findings"], [reversed_report["inferred"][0]])

    def test_failed_or_disagreeing_tool_does_not_corroborate(self):
        for check in (
            CheckResult("Ghidra", "failed", "Failed.", ("GetTickCount",)),
            CheckResult("Ghidra", "complete", "Different import.", ("GetCurrentProcessId",)),
        ):
            with self.subTest(check=check):
                result = scan([MATCH, check], corroborated_findings)
                self.assertEqual(result["rea_findings"], [])
                self.assertIn("No findings selected", result["rea"])
                self.assertIn("may call", result["inferred"][0]["text"])

    def test_selects_only_canonical_claim_and_exact_evidence(self):
        fake = Mock(return_value=[[CAPA_ID, GHIDRA_ID]])
        result = scan([MATCH, CheckResult("Ghidra", "complete", "Symbol found.", ("GetTickCount",))], fake)
        self.assertEqual(result["rea_findings"], result["inferred"])
        self.assertEqual(fake.call_args.args[0], (CAPA_ID, GHIDRA_ID))
        self.assertIn("may call", result["rea_findings"][0]["text"])

    def test_rejects_bad_claims_and_keeps_original_report(self):
        checks = [MATCH, CheckResult("Ghidra", "failed", "Could not complete.", ("GetTickCount",))]
        baseline = scan(checks)
        for proposal in (
            [{"text": "Safe", "references": [CAPA_ID]}],
            [[GHIDRA_ID]],
            [[CAPA_ID, GHIDRA_ID]],
            [[CAPA_ID], [CAPA_ID]],
            [[CAPA_ID, CAPA_ID]],
            [[{"id": CAPA_ID}]],
        ):
            with self.subTest(proposal=proposal):
                result = scan(checks, Mock(return_value=proposal))
                self.assertEqual(result["rea_findings"], [])
                self.assertIn("rejected", result["rea"])
                self.assertEqual(result["inferred"], baseline["inferred"])
                self.assertEqual(result["unverified"], baseline["unverified"])
                self.assertEqual(result["observed"], baseline["observed"])

    def test_no_match_and_tool_failure_cannot_generate_a_finding(self):
        checks = [
            CheckResult("capa", "complete", "No tracked match."),
            CheckResult("Ghidra", "failed", "Timeout."),
        ]
        result = scan(checks, Mock(return_value=[[CAPA_ID]]))
        self.assertEqual(result["rea_findings"], [])
        self.assertEqual(result["observed"], [])
        self.assertEqual([check["outcome"] for check in result["checks"]], ["no_match", "failed"])
        self.assertIn("its evidence is unknown", " ".join(result["unverified"]))

    def test_reporter_failure_does_not_corrupt_report(self):
        def fake(evidence_ids):
            raise ValueError("private tool error")

        result = scan([MATCH], fake)
        self.assertEqual(result["observed"][0]["id"], CAPA_ID)
        self.assertEqual(result["rea_findings"], [])
        self.assertNotIn("private tool error", result["rea"])
        self.assertEqual(result["inferred"], scan([MATCH])["inferred"])

    def test_non_plain_reporter_payload_cannot_hide_static_report(self):
        class BrokenList(list):
            def __len__(self):
                raise RuntimeError("broken length")

        for proposal in (BrokenList(), [BrokenList([CAPA_ID])]):
            result = scan([MATCH], Mock(return_value=proposal))
            self.assertEqual(result["rea_findings"], [])
            self.assertEqual(result["observed"][0]["id"], CAPA_ID)
            self.assertIn("rejected", result["rea"])

    def test_empty_and_disabled_reporter_are_distinct(self):
        self.assertIn("No findings selected", scan([MATCH], Mock(return_value=[]))["rea"])
        self.assertIn("local reporter is not enabled", scan([MATCH])["rea"])
