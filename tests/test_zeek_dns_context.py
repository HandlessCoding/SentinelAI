import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from verification.zeek_dns_context import enrich_alerts, main, read_fixture


class TestZeekDNSContext(unittest.TestCase):
    def test_cli_fixture_matches_exact_provenance_without_changing_scores(self):
        with redirect_stdout(io.StringIO()) as result:
            main()
        rows = json.loads(result.getvalue())
        self.assertEqual(rows[0]["dns_queries"], ["demo.example"])
        self.assertEqual([row["score"] for row in rows], [0.9, 0.8, 0.7, 0.6, 0.5])
        self.assertTrue(all("dns_queries" not in row for row in rows[1:]))

    def test_distinct_questions_preserved_and_unkeyed_rows_ignored(self):
        key = {"capture_id": "capture-a", "uid": "C1"}
        alerts = [key, {"uid": "C1"}, {"capture_id": "capture-a", "uid": ""}]
        dns = [
            key | {"query": "b.example"},
            key | {"query": "a.example"},
            key | {"query": "a.example"},
            key | {"query": None},
            {"uid": "C1", "query": "foreign.example"},
        ]
        rows = enrich_alerts(alerts, [key], dns)
        self.assertEqual(rows[0]["dns_queries"], ["a.example", "b.example"])
        self.assertEqual(rows[1:], alerts[1:])
        self.assertNotIn("dns_queries", key)

    def test_unverified_embedded_questions_cannot_be_printed_as_context(self):
        good = {"capture_id": "capture-a", "uid": "C1"}
        bad = {"capture_id": "capture-b", "uid": "C1"}
        alerts = [key | {"dns_queries": ["unverified.example"], "score": 0.9} for key in (good, bad)]
        rows = enrich_alerts(alerts, [good, bad, bad], [good | {"query": "verified.example"}])
        self.assertEqual(rows[0]["dns_queries"], ["verified.example"])
        self.assertNotIn("dns_queries", rows[1])
        self.assertEqual([row["score"] for row in rows], [0.9, 0.9])
        self.assertEqual(alerts[1]["dns_queries"], ["unverified.example"])

    def test_size_and_type_limits(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "test.jsonl"
            path.write_bytes(b"{}\n" * 32)
            self.assertEqual(len(read_fixture(path)), 32)
            for invalid in (b"{}\n" * 33, b" " * 4097, b"[]\n"):
                path.write_bytes(invalid)
                with self.assertRaises(ValueError):
                    read_fixture(path)
