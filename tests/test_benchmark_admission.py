"""Exercise benchmark receipt screening using synthetic aggregate counts."""

import json
import subprocess
import sys
import unittest

from verification.benchmark_admission import screen


def synthetic_receipt():
    return {
        "partition": "development",
        "counts": {"eligible": 3_000, "attack": 1_000, "benign": 1_700, "unknown": 300},
        "review": {
            "rights": "fixture rights",
            "lineage": "fixture lineage",
            "independence": "fixture separation",
            "feature_parity": "fixture parity",
            "label_join": "fixture label reconciliation",
        },
    }


class BenchmarkAdmissionTests(unittest.TestCase):
    def test_exact_boundary(self):
        self.assertEqual(screen(synthetic_receipt()), [])

    def test_one_connection_below_coverage(self):
        receipt = synthetic_receipt()
        receipt["counts"].update(benign=1_699, unknown=301)
        self.assertEqual(screen(receipt), ["insufficient_label_coverage"])

    def test_benign_only_cannot_pass_mixed_screen(self):
        receipt = synthetic_receipt()
        receipt["counts"].update(attack=0, benign=2_700)
        self.assertEqual(screen(receipt), ["insufficient_class_support"])

    def test_references_required(self):
        receipt = synthetic_receipt()
        receipt["review"].update(rights="  ", independence=True)
        del receipt["review"]["feature_parity"]
        self.assertEqual(
            screen(receipt),
            ["missing_rights_review", "missing_independence_review", "missing_feature_parity_review"],
        )

    def test_reserved_and_unspecified_partitions_stop_before_counts(self):
        for partition in ("holdout", None):
            with self.subTest(partition=partition):
                self.assertEqual(screen({"partition": partition}), ["not_development"])

    def test_malformed_counts(self):
        for values in ({"attack": True}, {"attack": -1}, {"unknown": 0}, {"eligible": 0}, {"benign": "1700"}):
            with self.subTest(values=values):
                receipt = synthetic_receipt()
                receipt["counts"].update(values)
                self.assertEqual(screen(receipt), ["invalid_counts"])

    def test_cli_does_not_authorize_scoring(self):
        result = self.run_cli(json.dumps(synthetic_receipt()))
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), {"status": "review_required", "reasons": []})

    def test_cli_fails_closed_on_duplicate_keys_and_oversize(self):
        for raw in ('{"partition":"holdout","partition":"development"}', " " * 16_385):
            with self.subTest(length=len(raw)):
                result = self.run_cli(raw)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(json.loads(result.stdout)["status"], "invalid")

    @staticmethod
    def run_cli(raw):
        return subprocess.run(
            [sys.executable, "-m", "verification.benchmark_admission"],
            input=raw, text=True, capture_output=True, check=False, timeout=10,
        )
