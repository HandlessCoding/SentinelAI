import unittest
from collections import Counter
from dataclasses import replace
from unittest.mock import patch

from tests.test_phase1_split import fixture
from verification.phase1 import iot_pairs, unraveled, ctu_bro
from verification.phase1_split import missing_coverage, REQUIRED, reconcile_events


class EvidenceTests(unittest.TestCase):
    def test_no_receipts(self):
        self.assertEqual(missing_coverage([]), REQUIRED)
        self.assertIsNone(reconcile_events([], []))

    def test_disjoint_evaluation_required(self):
        blocks = fixture()
        self.assertFalse(missing_coverage(blocks))
        for i, b in enumerate(blocks):
            if i:
                blocks[i] = replace(b, counts={k: v for k, v in b.counts.items() if k[0] != "infiltration"})
        blocks[0] = replace(blocks[0], role="free")
        self.assertEqual(missing_coverage(blocks), {"infiltration"})
        blocks[-1] = replace(fixture()[-1], links=blocks[-1].links | {"device-0"})
        self.assertEqual(missing_coverage(blocks), {"infiltration"})
        blocks[-1] = fixture()[-1]
        self.assertFalse(missing_coverage(blocks))

    def test_iot_duplicates_and_direction(self):
        row = [""] * 87
        row[0:7] = ["1.02", "uid", "a", "1", "b", "2", "tcp"]
        row[11:13] = ["1", "2"]
        row[-6:-3] = ["conn", "sensor", "folder"]
        key = iot_pairs.fingerprint("sensor", "folder", row)
        sig = iot_pairs.signature(row, 1, 2)
        for n in (1, 2, 3):
            counts = iot_pairs.reconcile([row] * n, {key: sig}, Counter())
            self.assertEqual(counts["singleton_matches"], int(n == 1))
        row[11:13] = ["2", "1"]
        self.assertEqual(iot_pairs.reconcile([row], {key: sig}, Counter())["singleton_matches"], 0)

    def test_cross_sensor_repeat(self):
        row = [""] * 89
        row[2], row[6], row[14] = "a", "b", "123"
        row[-3] = "Establish Foothold"
        seen, counts = {}, Counter()
        unraveled.observe(row, seen, counts, True)
        row[2], row[6] = row[6], row[2]
        row[-3] = "Benign"
        unraveled.observe(row, seen, counts, False)
        unraveled.observe(row[:-1], seen, counts, False)
        self.assertEqual(list(seen.values()), [None])
        self.assertEqual(counts["repeated_groups"], 1)
        self.assertEqual(counts["malformed"], 1)

    def test_cross_capture_repeat(self):
        def fake(i, *, on_exact):
            on_exact("shared", "normal" if i == 42 else "botnet")
            on_exact(i, "botnet")
            return {}

        with patch.object(ctu_bro, "audit", fake):
            result = ctu_bro.audit_all()
        self.assertEqual(result["normal_unique"], 0)
        self.assertEqual(result["botnet_unique"], 13)
        self.assertEqual(result["repeated_keys"], 1)
