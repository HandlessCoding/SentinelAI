"""Offline test seam for the Rust prototype's independent Python reference."""

from datetime import UTC, datetime
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
import unittest

from backend.zeek_stream import Source, prepare_row
from verification.zeek_parser.fixtures import benchmark_rows, golden_cases
from verification.zeek_parser.reference import fixture_digest, project, results, verify_output


ROOT = Path(__file__).resolve().parents[1]
SOURCE = Source("synthetic-parser", Path("fixture.conn.log"), "fixture", "fixture", "fixture", "fixture")
NOW = datetime.fromtimestamp(0, tz=UTC)


class ZeekParserReferenceTests(unittest.TestCase):
    def test_independent_goldens(self):
        cases = list(golden_cases())
        for data, expected in cases:
            self.assertEqual(verify_output(results(BytesIO(data)), expected), len(expected))
        self.assertEqual(fixture_digest(cases), fixture_digest(golden_cases()))
        self.assertEqual(
            fixture_digest(cases), "dd00099ffa01867f520a9f7122554713b43f1e4da891ab7cca6ab061bacd926b"
        )

    def test_accepted_projection_matches_connected_sensor_preparation(self):
        data, _ = next(golden_cases())
        rows = list(benchmark_rows(700)) + data.splitlines(keepends=True)
        for index, raw in enumerate(rows, 1):
            reference = next(results(BytesIO(raw)))
            with self.subTest(index=index):
                if reference["outcome"] == "rejected":
                    with self.assertRaises(ValueError):
                        prepare_row(SOURCE, index, "fixture", index, raw, NOW)
                else:
                    stored = prepare_row(SOURCE, index, "fixture", index, raw, NOW)
                    self.assertEqual(reference["flow"], project(stored, json.loads(raw)["uid"]))

    def test_projection_freezes_mapped_ipv6_without_changing_other_hosts(self):
        data, _ = next(golden_cases())
        parsed_flow = next(results(BytesIO(data)))["flow"]
        examples = (
            ("::ffff:192.0.2.1", "::ffff:c000:201"),
            ("::ffff:c000:201", "::ffff:c000:201"),
            ("2001:db8::1", "2001:db8::1"),
            ("192.0.2.1", "192.0.2.1"),
            (None, None),
        )
        for address, expected in examples:
            with self.subTest(address=address):
                stored = {**parsed_flow, "orig_host": address, "resp_host": address}
                projected = project(stored, "C1")
                self.assertEqual((projected["orig_host"], projected["resp_host"]), (expected, expected))
                self.assertEqual(stored["orig_host"], address)

    def test_comparator_detects_corrupted_golden(self):
        data, expected = next(golden_cases())
        wrong = [{**expected[0], "line": 99}, *expected[1:]]
        with self.assertRaisesRegex(ValueError, r"mismatch at line 1"):
            verify_output(results(BytesIO(data)), wrong)
        verify_output(results(BytesIO(data)), expected)
        with self.assertRaisesRegex(ValueError, r"mismatch at line 1"):
            verify_output([None], [])

    def test_comparator_rejects_equal_looking_json_types(self):
        flow = {"schema_version": 1, "line": 1, "flow": {"orig_port": 1}}
        for wrong in (True, 1.0, "1"):
            with self.subTest(wrong_type=type(wrong).__name__):
                with self.assertRaisesRegex(ValueError, r"mismatch at line 1"):
                    verify_output([{**flow, "flow": {"orig_port": wrong}}], [flow])
        verify_output([dict(reversed(list(flow.items())))], [flow])

    def test_reference_cli_reads_stdin_and_only_outputs_versioned_results(self):
        case_list = list(golden_cases())
        for data, expected in case_list:
            with self.subTest(byte_length=len(data)):
                run = subprocess.run(
                    [sys.executable, "-B", "-m", "verification.zeek_parser.reference"],
                    cwd=ROOT,
                    input=data,
                    capture_output=True,
                    check=True,
                    timeout=15,
                )
                self.assertFalse(run.stderr)
                verify_output(map(json.loads, run.stdout.splitlines()), expected)


if __name__ == "__main__":
    unittest.main()
