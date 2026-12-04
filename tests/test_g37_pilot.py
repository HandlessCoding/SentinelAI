"""Exercise the complete G37 phase order without opening a lab network."""

import unittest
from contextlib import contextmanager
from unittest.mock import Mock, patch

from verification.g37_guest_pilot import GuestPilot
from verification.g37_pilot import run_pilot


class PilotLifecycleTests(unittest.TestCase):
    def test_guest_applies_capture_settings_before_monitoring_and_opens_sockets_after_snapshot(self):
        guest = GuestPilot.__new__(GuestPilot)
        guest.route_probes = {}
        guest.fixture = Mock()
        guest.require_host_boundary = Mock()
        guest.require_isolation = Mock()
        guest.record = Mock()
        events = []

        @contextmanager
        def observe(*, capture_interface):
            events.append(("monitor", capture_interface))
            yield object()

        @contextmanager
        def serve(fixture):
            events.append(("open", fixture.isolation))
            yield

        isolation = {"role": "sensor"}
        with (
            patch(
                "verification.g37_guest_pilot.settings_for_capture",
                side_effect=lambda: events.append("settings"),
            ),
            patch("verification.g37_guest_pilot.route_change_monitor", side_effect=observe),
            patch(
                "verification.g37_guest_pilot.verify_isolation",
                side_effect=lambda *_: events.append("snapshot") or isolation,
            ),
            patch("verification.g37_guest_pilot.serve_pilot_fixture", side_effect=serve),
            patch("verification.g37_guest_pilot.run_pilot") as runner,
        ):
            runner.return_value.final.rows_seen = 9
            guest.execute()

        self.assertEqual(events, ["settings", ("monitor", "lab0"), "snapshot", ("open", isolation)])
        guest.record.assert_called_once_with("guest_measurements_complete", {"rows": 9})
        self.assertIsNone(guest._routes)

    def test_runs_both_capture_windows_and_keeps_combined_capture_open_through_recovery(self):
        events = []
        restart = object()
        pilot = Mock()

        @contextmanager
        def capture(phase):
            events.append(("open", phase))
            yield
            events.append(("close", phase))

        pilot.capture.side_effect = capture
        pilot.measure_baseline.side_effect = lambda: events.append("baseline")
        pilot.measure_combined.side_effect = lambda: events.append("combined") or restart
        pilot.verify_capture.side_effect = lambda phase: events.append(("verify", phase))
        pilot.verify_duplicate.side_effect = lambda: events.append("duplicate")

        self.assertIs(run_pilot(pilot), restart)
        self.assertEqual(
            events,
            [
                ("open", "baseline"),
                "baseline",
                ("close", "baseline"),
                ("verify", "baseline"),
                ("open", "combined"),
                "combined",
                ("close", "combined"),
                ("verify", "combined"),
                "duplicate",
            ],
        )

    def test_failed_recovery_closes_combined_capture_and_prevents_restart_or_pass(self):
        events = []
        pilot = Mock()

        @contextmanager
        def capture(phase):
            try:
                yield
            finally:
                events.append(phase)

        pilot.capture.side_effect = capture
        pilot.measure_combined.side_effect = ValueError("Native generation was not sealed")
        with self.assertRaisesRegex(ValueError, "not sealed"):
            run_pilot(pilot)
        self.assertEqual(events, ["baseline", "combined"])
        pilot.verify_duplicate.assert_not_called()
