"""Synthetic aggregate receipts only. Never open a recording."""

import unittest
from dataclasses import replace
from verification.phase1_split import Block, REQUIRED, _search as plan


def fixture():
    blocks = []
    for i, (project, role) in enumerate(
        [
            ("genis", "train"),
            ("ton", "train"),
            ("ait", "train"),
            ("ctu", "validation"),
            ("farm", "calibration"),
            ("uwf", "evaluation"),
            ("cesnet", "evaluation"),
        ]
    ):
        counts = {("benign", "baseline"): 4_600_000}
        for family in REQUIRED:
            for variant in ("first", "second"):
                counts[family, variant] = 25_000
        blocks.append(
            Block(
                project,
                role,
                frozenset({f"network-{i}", f"capture-{i}", f"episode-{i}", f"device-{i}"}),
                counts,
                "receipt-" + str(i),
            )
        )
    return blocks


class SplitTests(unittest.TestCase):
    def test_maximum_and_floor(self):
        blocks = fixture()
        self.assertGreater(plan(blocks).rows, 14_000_000)
        small = [replace(b, counts={k: 1 for k in b.counts}) for b in blocks]
        self.assertIsNone(plan(small))
        extra = replace(
            blocks[2],
            project="iot_sfc",
            links=frozenset({"network-x", "device-x", "capture-x", "episode-x"}),
            receipt="extra",
        )
        best = plan(blocks + [extra])
        self.assertEqual(best.rows, 4 * sum(extra.counts.values()))

    def test_overlap_and_reuse(self):
        for link in fixture()[0].links:
            b = fixture()
            b[-1] = replace(b[-1], links=b[-1].links | {link.upper()})
            self.assertIsNone(plan(b))
        b = fixture()
        with self.assertRaises(ValueError):
            plan(b + [b[0]])

    def test_reject_concentration_and_missing_evidence(self):
        for edit in (
            dict(receipt=""),
            dict(project="ton"),
            dict(counts={("benign", "baseline"): 50_000_000}),
            dict(role="reserved"),
        ):
            b = fixture()
            b[0] = replace(b[0], **edit)
            self.assertIsNone(plan(b))
        b = fixture()
        for i in range(3):
            b[i] = replace(b[i], counts={k: n for k, n in b[i].counts.items() if k != ("botnet", "first")})
        self.assertIsNone(plan(b))

    def test_mixed_evaluation_and_locked_roles(self):
        b = fixture()
        b[-1] = replace(b[-1], counts={("benign", "baseline"): 1})
        self.assertIsNone(plan(b))
        self.assertIsNone(plan([]))

    def test_free_roles_and_cap(self):
        b = fixture()
        b[3:] = [replace(x, role="free") for x in b[3:]]
        result = plan(b)
        self.assertEqual(result.roles.count("evaluation"), 2)
        self.assertEqual(result.roles.count("train"), 3)
        b[0] = replace(b[0], counts={k: 4 * n for k, n in b[0].counts.items()})
        self.assertIsNone(plan(b))

    def test_sorted_global_ledger(self):
        from verification.phase1_split import reconcile_events

        b = [replace(x, project="genis", counts={("benign", "base"): 1}) for x in fixture()[:2]]
        first = ("1" * 64, 0, "benign", "base")
        last = ("2" * 64, 1, "benign", "base")
        self.assertIsNone(reconcile_events(b, [first, last]))
        for invalid in (
            [first],
            [last, first],
            [first, ("1" * 64, 1, "benign", "base")],
            [first, ("2" * 64, 0, "benign", "base")],
        ):
            with self.assertRaises(ValueError):
                reconcile_events(b, invalid)

    def test_exclusions_and_conflicting_optional_block(self):
        b = fixture()
        optional = replace(b[0], receipt="optional", role="free", counts={("other", "one"): 1})
        self.assertEqual(plan(b + [optional]).roles[-1], "unused")
        incomplete = replace(optional, role="reserved", links=frozenset({"network-x"}))
        with self.assertRaises(ValueError):
            plan(b + [incomplete])

    def test_catalog_exclusion_precedes_event_access(self):
        from verification.phase1_split import reconcile_events

        with self.assertRaisesRegex(ValueError, "reserved"):
            reconcile_events([replace(fixture()[0], project="aws")], None)

    def test_catalog_variants_and_pool_are_never_candidates(self):
        from verification.phase1_split import reconcile_events

        for project in (
            "aws",
            "nf-cse-cic-ids2018-v2",
            "cse-cic-ids2018",
            "nf-uq-nids-v3",
            "nf_cse_cic_ids2018_v1",
            "aws-2018",
            "cic-ids2018",
            "uwf-fall24-2",
            "uwf-sum25-1",
            "uwf-sum25-2",
        ):
            b = fixture()
            b[0] = replace(b[0], project=project)
            with self.assertRaisesRegex(ValueError, "reserved"):
                plan(b)
            with self.assertRaisesRegex(ValueError, "reserved"):
                reconcile_events(b, None)
            b[0] = replace(b[0], role="reserved")
            self.assertIsNone(plan(b))

    def test_floor_inclusive_and_three_independent_projects(self):
        b = fixture()
        for i, amount in enumerate((6000000, 5000000, 3000000)):
            b[i] = replace(b[i], counts={**b[i].counts, ("benign", "baseline"): amount - 400000})
        self.assertEqual(plan(b).rows, 14_000_000)
        b[0] = replace(b[0], counts={**b[0].counts, ("benign", "baseline"): 5599999})
        self.assertIsNone(plan(b))


class CheckpointTests(unittest.TestCase):
    def test_relaxed_capacity_is_tight_and_separate_from_admission(self):
        import json
        from pathlib import Path
        from collections import Counter
        from verification.phase1.iot_screen import LABELS

        root = Path(__file__).resolve().parents[1] / "docs/research/level-2"
        data = json.loads((root / "phase1_arithmetic.json").read_text())
        checkpoint = json.loads((root / "phase1_checkpoint.json").read_text())
        self.assertFalse(checkpoint["training_authorized"])
        self.assertFalse(any(checkpoint["new_assignments"].values()))
        self.assertEqual(checkpoint["sources"]["aws"], "reserved_parent_campaign")
        self.assertEqual(data["status"], "diagnostic_only")
        self.assertNotIn("aws", data["inputs"])
        self.assertLessEqual(
            set(data["screens"]["iot_sfc"]["provisional"]), LABELS | {"outside_window_background"}
        )
        result = data["result"]
        n = result["rows"]
        a = result["attacks"]
        self.assertEqual(n, 2 * sum(sum(v.values()) for p, v in data["inputs"].items() if p != "ton"))
        families = Counter()
        core = set()
        for project, selected in result["selected"].items():
            for k, v in selected.items():
                self.assertGreaterEqual(v, 0)
                self.assertLessEqual(v, data["inputs"][project][k])
            total = sum(selected.values())
            attacks = total - selected.get("benign", 0)
            self.assertLessEqual(2 * total, n)
            self.assertLessEqual(2 * attacks, a)
            if total * 20 >= n and attacks * 20 >= a:
                core.add(project)
            families.update(selected)
        self.assertEqual(families.total(), n)
        self.assertEqual(n - families.pop("benign"), a)
        self.assertLessEqual(4 * max(families.values()), a)
        self.assertGreaterEqual(len(core), 3)
        self.assertEqual(set(result["core"]), core)
        self.assertNotIn("infiltration", families)
