"""Check the per-network scorecard against synthetic outcome counts."""

import unittest
from fractions import Fraction

from verification.benchmark_scorecard import Counts, summarize


class BenchmarkScorecardTests(unittest.TestCase):
    def test_boundary_is_inclusive(self):
        record = summarize(("one",), {"one": Counts(99, 1, 1, 99)})
        self.assertTrue(record.all_observed_targets_met)
        self.assertEqual(record.networks[0].recall, Fraction(99, 100))
        self.assertEqual(record.networks[0].false_positive_rate, Fraction(1, 100))

    def test_big_network_cannot_hide_small_network_failure(self):
        record = summarize(
            ("large", "small"),
            {"large": Counts(100_000, 0, 0, 100_000), "small": Counts(980, 20, 15, 985)},
        )
        self.assertFalse(record.all_observed_targets_met)
        self.assertEqual(record.networks[1].status, "observed_target_missed")
        self.assertEqual(record.lowest_recall_networks, ("small",))
        self.assertEqual(record.highest_false_positive_networks, ("small",))

    def test_missing_network_does_not_disappear(self):
        record = summarize(("observed", "absent"), {"observed": Counts(100, 0, 0, 100)})
        self.assertFalse(record.all_observed_targets_met)
        self.assertEqual(record.networks[1].status, "missing_network")
        self.assertIsNone(record.networks[1].recall)

    def test_missing_class_and_zero_observed_errors_are_distinct(self):
        record = summarize(
            ("benign-only", "attack-only"),
            {"benign-only": Counts(0, 0, 0, 1_000), "attack-only": Counts(1_000, 0, 0, 0)},
        )
        self.assertFalse(record.all_observed_targets_met)
        self.assertIsNone(record.networks[0].recall)
        self.assertEqual(record.networks[0].false_positive_rate, 0)
        self.assertEqual(record.networks[1].recall, 1)
        self.assertIsNone(record.networks[1].false_positive_rate)
        self.assertTrue(all(row.status == "missing_class" for row in record.networks))

    def test_ties_keep_roster_order(self):
        record = summarize(("b", "a"), {"a": Counts(99, 1, 1, 99), "b": Counts(198, 2, 2, 198)})
        self.assertEqual(record.lowest_recall_networks, ("b", "a"))
        self.assertEqual(record.highest_false_positive_networks, ("b", "a"))

    def test_unsupported_rosters_and_bad_counts_fail_closed(self):
        for expected, results in (((), {}), (("a", "a"), {}), (("a",), {"b": Counts(1, 0, 0, 1)})):
            with self.subTest(expected=expected), self.assertRaises(ValueError):
                summarize(expected, results)
        for bad in (True, -1, 1.5):
            with self.subTest(count=bad), self.assertRaises(ValueError):
                Counts(100, 0, bad, 100)
