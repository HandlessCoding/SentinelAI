"""Verify the sensor guest capacity measurements against fixed Linux counter samples."""

import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from verification.g37_capacity import (
    CapacitySample,
    FilesystemCapacity,
    check_capacity_sample,
    cpu_busy_percent,
    cpu_busy_upper_bound,
    sample_capacity,
)


class CapacityTests(unittest.TestCase):
    def test_linux_counters_use_available_memory_and_exclude_guest_cpu_double_counting(self):
        with (
            TemporaryDirectory() as folder,
            patch("verification.g37_capacity.monotonic_ns", side_effect=(10, 11, 12, 60, 61, 62)),
        ):
            proc = Path(folder)
            (proc / "meminfo").write_text("MemFree: 1 kB\nMemAvailable: 262144 kB\n")
            (proc / "vmstat").write_text("pswpin 12\npswpout 34\noom_kill 2\n")
            (proc / "stat").write_text("cpu  100 0 0 100 50 0 0 0 80 0\ncpu0 0 0 0 0\n")
            first = sample_capacity({"capture": proc}, proc_root=proc)
            (proc / "stat").write_text("cpu  160 0 0 125 65 0 0 0 119 0\n")
            last = sample_capacity({"capture": proc}, proc_root=proc)

        self.assertEqual(first.memory_available_bytes, 256 * 1024**2)
        self.assertEqual(first.swap_pages, (12, 34))
        self.assertEqual(first.cpu_read_ns, (10, 11))
        self.assertEqual(first.completed_ns, 12)
        self.assertEqual(first.oom_kills, 2)
        self.assertGreater(first.filesystems["capture"].available_bytes, 0)
        self.assertEqual(cpu_busy_percent(first, last), 60)

    def test_resource_checks_fail_on_low_resources_swap_and_lost_filesystem_samples(self):
        start = CapacitySample(
            (100, 101), (0,) * 8, 256 * 1024**2, (12, 34), 2, {"capture": FilesystemCapacity(5, 1024**3)}, 102
        )
        limits = {"min_memory_bytes": 256 * 1024**2, "min_free_bytes": 1024**3}
        check_capacity_sample(start, start, **limits)
        failures = (
            (replace(start, memory_available_bytes=start.memory_available_bytes - 1), "memory"),
            (replace(start, swap_pages=(12, 35)), "Swap"),
            (replace(start, oom_kills=3), "OOM kill"),
            (replace(start, filesystems={"capture": FilesystemCapacity(5, 1024**3 - 1)}), "free-space"),
            (replace(start, filesystems={"capture": FilesystemCapacity(6, 1024**3)}), "device changed"),
            (replace(start, filesystems={}), "scope"),
        )
        for sample, message in failures:
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                check_capacity_sample(start, sample, **limits)

    def test_fixed_window_bound_does_not_count_late_idle_as_available_time(self):
        def sample(time, user, idle):
            return CapacitySample((time, time), (user, 0, 0, idle, 0, 0, 0, 0), 0, (0, 0), 0, {}, time)

        start = sample(0, 0, 0)
        before = sample(5999, 5400, 599)
        after = sample(6090, 5400, 690)
        self.assertLess(cpu_busy_percent(start, after), 90)
        self.assertGreaterEqual(cpu_busy_upper_bound((start, start), (before, after)), 90)

    def test_fixed_window_rejects_io_wait_decreasing_between_start_reads(self):
        start = CapacitySample((1, 1), (0, 0, 0, 0, 10, 0, 0, 0), 0, (0, 0), 0, {}, 1)
        after_start = replace(start, cpu_read_ns=(2, 2), cpu_ticks=(0,) * 8, completed_ns=2)
        end = replace(start, cpu_read_ns=(3, 3), cpu_ticks=(90, 0, 0, 10, 10, 0, 0, 0), completed_ns=3)
        with self.assertRaisesRegex(ValueError, "Invalid CPU window counters"):
            cpu_busy_upper_bound((start, after_start), (end, end))
