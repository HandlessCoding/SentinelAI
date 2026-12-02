"""Verify the scheduling contract without traffic or a 180-second test delay."""

import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from verification.g37_capacity import CapacitySample, FilesystemCapacity
from verification.g37_normal_window import observe_normal_window
from verification.g37_persistence import PersistencePoll

NS = 10**9
LIMITS = {
    "poll_ms": 100,
    "resource_sample_ms": 1000,
    "min_available_memory_mib": 256,
    "min_available_filesystem_mib": 1024,
    "launch_within_seconds": 5,
    "cpu_minute_busy_limit_percent_exclusive": 90,
}


class NormalWindowTests(unittest.TestCase):
    def run_window(self, busy, events, observer, fixture, *, delayed_final_sample=False):
        now = 0

        def clock():
            return now

        def advance(seconds):
            nonlocal now
            now += round(seconds * NS)

        def capacity(_):
            tick = now // NS
            return CapacitySample(
                (now, now),
                (busy * tick, 0, 0, (100 - busy) * tick, 0, 0, 0, 0),
                256 * 1024**2,
                (0, 0),
                0,
                {"test": FilesystemCapacity(1, 1024**3)},
                now + NS if delayed_final_sample and now == 3 * NS else now,
            )

        if observer is not None:
            observer.poll.side_effect = lambda: PersistencePoll((now, now), None)
            observer.finish.return_value = ()
        with (
            patch("verification.g37_normal_window.monotonic_ns", clock),
            patch("verification.g37_normal_window.sleep", advance),
            patch("verification.g37_normal_window.sample_capacity", capacity),
        ):
            observe_normal_window(
                observer,
                {"test": Path(".")},
                LIMITS,
                seconds=3,
                require_isolation=lambda: None,
                request_fixture=fixture,
                record=lambda label, detail: events.append((label, detail)),
            )

    def test_keeps_three_resource_windows_and_retains_empty_database_polls(self):
        events, observer, fixture = [], MagicMock(), MagicMock()
        self.run_window(60, events, observer, fixture)
        fixture.assert_called_once_with(0)
        observer.finish.assert_called_once_with(0, 3 * NS)
        polls = [detail for name, detail in events if name == "persistence_poll"]
        self.assertEqual([detail["native_read_ns"][0] for detail in polls], list(range(0, 3 * NS, NS // 10)))
        windows = [detail for name, detail in events if name == "cpu_window"]
        self.assertEqual([detail["scheduled_ns"][1] for detail in windows], [NS, 2 * NS, 3 * NS])
        self.assertEqual([detail["busy_upper_bound_percent"] for detail in windows], [60, 60, 60])

    def test_records_exclusive_cpu_failure_without_finalizing_the_phase(self):
        events, observer, fixture = [], MagicMock(), MagicMock()
        with self.assertRaisesRegex(ValueError, "exclusive busy limit"):
            self.run_window(90, events, observer, fixture)
        self.assertEqual(events[-1][0], "cpu_window")
        self.assertEqual(events[-1][1]["busy_upper_bound_percent"], 90)
        observer.finish.assert_not_called()

    def test_baseline_records_three_cpu_windows_without_reading_postgresql(self):
        events, fixture = [], MagicMock()
        self.run_window(90, events, None, fixture)
        self.assertFalse(any(label == "persistence_poll" for label, _ in events))
        windows = [detail for label, detail in events if label == "cpu_window"]
        self.assertEqual([detail["phase"] for detail in windows], ["baseline"] * 3)
        self.assertEqual([detail["busy_upper_bound_percent"] for detail in windows], [90] * 3)

    def test_rejects_final_sample_whose_cpu_read_is_on_time_but_capacity_reads_finish_late(self):
        events, observer, fixture = [], MagicMock(), MagicMock()
        with self.assertRaisesRegex(ValueError, "missed a scheduled interval"):
            self.run_window(60, events, observer, fixture, delayed_final_sample=True)
        self.assertEqual(events[-1][1]["cpu_read_ns"], (3 * NS, 3 * NS))
        self.assertEqual(events[-1][1]["completed_ns"], 4 * NS)
        observer.finish.assert_not_called()
