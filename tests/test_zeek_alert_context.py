"""Verify the normal offline evidence entry point and its trust boundary."""

import io
import json
import unittest
from contextlib import redirect_stdout

from verification.zeek_alert_context import combine, main


class ExactAlertContextTests(unittest.TestCase):
    def setUp(self):
        self.alert = {"id": "alert-1", "batch_id": "batch-1", "record_index": 0, "score": 0.83}
        self.origin = {"capture_id": "capture-a", "source_row": 1, "uid": "CShared"}
        self.receipt = self.alert | self.origin
        self.dns = self.origin | {"query": "match.example"}
        self.tls = self.origin | {"version": "TLSv13", "established": False, "server_name": "private.example"}

    def combine(self, *, alerts=None, receipts=None, conns=None, dns=None, tls=None):
        return combine(
            [self.alert] if alerts is None else alerts,
            [self.receipt] if receipts is None else receipts,
            [self.origin] if conns is None else conns,
            [self.dns] if dns is None else dns,
            [self.tls] if tls is None else tls,
        )

    def test_exact_connection_preserves_score_and_limits_output(self):
        (row,) = self.combine()
        self.assertEqual(row["score"], 0.83)
        self.assertEqual(row["evidence"]["dns_queries"], ["match.example"])
        self.assertEqual(row["evidence"]["tls"], {"version": "TLSv13", "established": False})
        self.assertNotIn("private.example", json.dumps(row))
        self.assertEqual(
            self.alert, {"id": "alert-1", "batch_id": "batch-1", "record_index": 0, "score": 0.83}
        )
        self.assertEqual(self.combine(), self.combine())

    def test_alert_metadata_is_not_a_trusted_receipt(self):
        forged = self.alert | self.origin | {"evidence": {"dns_queries": ["embedded.example"]}}
        (row,) = self.combine(alerts=[forged], receipts=[])
        self.assertIsNone(row["evidence"])
        self.assertNotIn("embedded", json.dumps(row))

    def test_receipt_must_match_alert_batch_and_zero_based_record(self):
        for change in ({"id": "wrong"}, {"batch_id": "wrong"}, {"record_index": 1}, {"record_index": False}):
            with self.subTest(change=change):
                (row,) = self.combine(receipts=[self.receipt | change])
                self.assertIsNone(row["evidence"])

    def test_wrong_capture_and_wrong_source_row_are_not_substituted(self):
        for update in ({"capture_id": "capture-b"}, {"source_row": 2}, {"uid": "Wrong"}):
            with self.subTest(update=update):
                (row,) = self.combine(receipts=[self.receipt | update])
                self.assertIsNone(row["evidence"])
        shadow = self.origin | {"capture_id": "capture-b"}
        (row,) = self.combine(
            conns=[self.origin, shadow], dns=[shadow | self.dns | {"capture_id": "capture-b"}], tls=[]
        )
        self.assertIsNone(row["evidence"])

    def test_duplicate_authority_blocks_context(self):
        (row,) = self.combine(receipts=[self.receipt, self.receipt])
        self.assertIsNone(row["evidence"])
        (row,) = self.combine(conns=[self.origin, self.origin | {"source_row": 2}])
        self.assertIsNone(row["evidence"])
        (row,) = self.combine(conns=[self.origin, self.origin | {"uid": "CAlternate"}])
        self.assertIsNone(row["evidence"])

    def test_tls_ambiguity_does_not_hide_verified_dns(self):
        (row,) = self.combine(tls=[self.tls, self.tls])
        self.assertEqual(row["evidence"]["dns_queries"], ["match.example"])
        self.assertIsNone(row["evidence"]["tls"])

    def test_unknown_tls_and_private_dns_names_are_not_exported(self):
        bad_dns = [
            self.dns | {"query": name} for name in ("corp.internal", "bad\n.example", "a_" + ".example")
        ]
        (row,) = self.combine(dns=bad_dns, tls=[self.tls | {"version": "Other", "established": 0}])
        self.assertIsNone(row["evidence"])
        (row,) = self.combine(dns=bad_dns, tls=[self.tls | {"version": "Other", "established": True}])
        self.assertEqual(row["evidence"]["tls"], {"version": None, "established": True})

    def test_dns_evidence_is_sorted_deduplicated_and_bounded(self):
        names = ("e.example", "b.example", "a.example", "a.example", "d.example", "c.example")
        (row,) = self.combine(dns=[self.dns | {"query": name} for name in names], tls=[])
        self.assertEqual(row["evidence"]["dns_queries"], ["a.example", "b.example", "c.example", "d.example"])

    def test_input_bound_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "row limit"):
            self.combine(conns=[self.origin] * 33)

    def test_command_line_fixture_uses_only_verified_evidence(self):
        with redirect_stdout(io.StringIO()) as stdout:
            main()
        rows = json.loads(stdout.getvalue())
        self.assertEqual([row["score"] for row in rows], [0.9, 0.8, 0.7, 0.6, 0.5, 0.4])
        self.assertEqual(rows[0]["evidence"]["dns_queries"], ["demo.example"])
        self.assertIsNone(rows[0]["evidence"]["tls"])
        self.assertEqual(rows[-1]["evidence"]["tls"], {"version": "TLSv13", "established": True})
        self.assertEqual(rows[-1]["evidence"]["dns_queries"], [])
        self.assertTrue(all(row["evidence"] is None for row in rows[1:-1]))
