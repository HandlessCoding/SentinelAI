"""The pilot coordinator authorizes a single bounded client phase at a time."""

import unittest
from unittest.mock import patch

from verification.g37_fixture_gate import FixtureGate


class FixtureGateTests(unittest.TestCase):
    def test_only_admitted_phase_can_start_and_completed_phase_cannot_be_replayed(self):
        gate = FixtureGate(("first", "second"), launch_within_seconds=5)
        self.assertIsNone(gate.ready())
        with self.assertRaisesRegex(ValueError, "Unexpected"):
            gate.start("first")
        gate.admit("first", 0)
        with patch("verification.g37_fixture_gate.monotonic_ns", return_value=1):
            self.assertEqual(gate.ready(), "first")
            with self.assertRaisesRegex(ValueError, "Unexpected"):
                gate.start("second")
            gate.start("first")
            self.assertIsNone(gate.ready())
            self.assertEqual(gate.finish("first"), 1)
        with self.assertRaisesRegex(ValueError, "Unexpected"):
            gate.start("first")
        gate.admit("second", 2)

    def test_expired_phase_cannot_start(self):
        gate = FixtureGate(("first",), launch_within_seconds=5)
        gate.admit("first", 0)
        with patch("verification.g37_fixture_gate.monotonic_ns", return_value=5_000_000_001):
            self.assertIsNone(gate.ready())
            with self.assertRaisesRegex(ValueError, "elapsed"):
                gate.start("first")
