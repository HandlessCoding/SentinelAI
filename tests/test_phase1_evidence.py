import unittest
from pathlib import Path
from verification.phase1.iot_actor import classify
import json
from datetime import datetime
from verification.phase1.ait_sensor import inspect_events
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
            self.assertEqual(counts["displaced_matches"], int(n > 1))
        row[11:13] = ["2", "1"]
        self.assertEqual(iot_pairs.reconcile([row], {key: sig}, Counter())["singleton_matches"], 0)

    def test_cross_sensor_repeat(self):
        row = [""] * 89
        row[2], row[6], row[14] = "a", "b", "123"
        row[-3] = "Establish Foothold"
        row[-4] = "Hijack Execution Flow: Path Interception by PATH Environment Variable"
        seen, counts = {}, Counter()
        unraveled.observe(row, seen, counts, True)
        row[2], row[6] = row[6], row[2]
        row[-3] = "Benign"
        unraveled.observe(row, seen, counts, False)
        unraveled.observe(row[:-1], seen, counts, False)
        self.assertEqual(list(seen.values()), [None])
        self.assertEqual(counts["repeated_groups"], 1)
        self.assertEqual(counts["malformed"], 1)
        self.assertEqual(counts["path_interception"], 1)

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


class SensorTests(unittest.TestCase):
    def test_same_source_and_window(self):
        post = datetime(2020, 1, 1)
        base = {
            "src_ip": "a",
            "proto": "TCP",
            "src_port": 1,
            "dest_ip": "b",
            "dest_port": 2,
            "event_type": "tls",
            "timestamp": post.isoformat(),
        }
        events = [
            base,
            base,
            dict(base, src_port=2),
            dict(base, src_port=3, src_ip="c"),
            dict(base, src_port=4, timestamp="2020-01-01T00:01:00"),
            dict(base, event_type="http", http={"http_method": "POST"}),
        ]
        c = inspect_events([json.dumps(x) for x in events] + ["{"], post, "a")
        self.assertEqual(
            c, {"tls": 3, "tls_links": 2, "sites_multiple_tls": 1, "visible_posts": 1, "invalid": 1}
        )


class AttributionTests(unittest.TestCase):
    def test_actor_time_target_and_ordinal(self):
        row = [""] * 87
        row[0], row[2], row[4], row[-7] = "10", "a", "b", "scanning"
        row[-3:] = ["window", "1", "originator"]
        index = {("a", "scanning"): [(9, 11, {"b"}, 1)]}
        self.assertEqual(classify(row, index), "explicit_zero")
        row[4] = "c"
        self.assertEqual(classify(row, index), "no_unique_source_window")
        index["a", "scanning"].append((10, 12, None, 0))
        self.assertEqual(classify(row, index), "broad_one")
        row[4] = "b"
        self.assertEqual(classify(row, index), "no_unique_source_window")
        row[0] = "8"
        self.assertEqual(classify(row, index), "no_unique_source_window")


class ParityReportTests(unittest.TestCase):
    def test_retained_counts_and_capacity(self):
        root = Path(__file__).resolve().parents[1] / "docs/research/level-2"
        report = json.loads((root / "phase1_ctu_parity.json").read_text())
        previous = json.loads((root / "phase1_arithmetic.json").read_text())["inputs"]
        self.assertEqual(set(report["captures"]), set(map(str, range(42, 55))))
        totals = Counter()
        for capture in report["captures"].values():
            self.assertRegex(capture.pop("sha256"), "^[0-9a-f]{64}$")
            totals.update(capture)
            for tag in ("normal", "botnet"):
                key = tag + "_candidates"
                self.assertEqual(
                    capture[key], sum(n for k, n in capture.items() if k.startswith(tag + "_") and k != key)
                )
        for k, n in totals.items():
            self.assertEqual(n, report["totals"][k])
        for tag, family in (("normal", "benign"), ("botnet", "botnet")):
            self.assertEqual(totals[tag + "_candidates"], previous["ctu"][family])
            self.assertEqual(totals[tag + "_exact"], report["totals"][tag + "_unique"])
        ceiling = sum(sum(v.values()) for k, v in previous.items() if k not in ("ton", "ctu"))
        ceiling += totals["normal_exact"] + totals["botnet_exact"]
        self.assertEqual(14_000_000 - ceiling, 2_109_384)
