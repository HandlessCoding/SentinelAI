"""Require exact independent packet drop evidence before accepting capture health."""

import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from ml.lab_zeek import Flow
from verification.g37_capture import read_zeek_source_drops, verify_capture_drops, verify_packet_matches
from verification.g37_live_capture import capture_live_window


class CaptureTimestampTests(unittest.TestCase):
    def test_refuses_to_start_collectors_when_kernel_timestamp_setup_fails(self):
        with (
            TemporaryDirectory() as directory,
            patch("verification.g37_live_capture.sys.platform", "linux"),
            patch("verification.g37_live_capture.socket.socket") as create_socket,
            patch("verification.g37_live_capture.read_interface_rx_dropped", return_value=0),
            patch("verification.g37_live_capture.native_zeek_process") as zeek,
            patch("verification.g37_live_capture.Recorder") as recorder,
        ):
            context = create_socket.return_value
            context.__enter__.return_value.setsockopt.side_effect = OSError("Receive timestamping unavailable")
            with self.assertRaisesRegex(OSError, "Receive timestamping unavailable"):
                with capture_live_window(
                    Path(directory), "baseline", version="8.0.11", rotation_seconds=60, require_isolation=lambda: None
                ):
                    self.fail("Capture started without early timestamps")
            context.__exit__.assert_called_once()
            zeek.assert_not_called()
            recorder.assert_not_called()


class CaptureDropTests(unittest.TestCase):
    def test_zeek_diagnostics_distinguish_unavailable_drops_and_unprocessed_packets(self):
        summary = "<params>, line 1: 12 packets received on interface lab0, 1 (8.33%) dropped, 0 (0.00%) not processed"
        self.assertIsNone(read_zeek_source_drops("Zeek started"))
        self.assertEqual(read_zeek_source_drops(summary), 1)
        with self.assertRaisesRegex(ValueError, "exactly the lab interface"):
            read_zeek_source_drops(summary.replace("lab0", "other0"))
        with self.assertRaisesRegex(ValueError, "left packets unprocessed"):
            read_zeek_source_drops(summary.replace("0 (0.00%) not processed", "1 (8.33%) not processed"))

    def test_accepts_unchanged_interface_and_zero_recorder_drops(self):
        summary = "18 packets captured\n25 packets received by filter\n0 packets dropped by kernel\n"
        receipt = verify_capture_drops(9, 9, summary, zeek_source_drops=None)
        self.assertEqual(receipt.recorder_kernel_drops, 0)
        self.assertIsNone(receipt.zeek_source_drops)

    def test_rejects_missing_ambiguous_nonzero_and_reset_counters(self):
        zero = "0 packets dropped by kernel\n"
        failures = (
            (9, 9, "", None),
            (9, 9, zero + zero, None),
            (9, 9, "1 packet dropped by kernel\n", None),
            (9, 10, zero, None),
            (9, 1, zero, None),
            (9, 9, zero, 1),
        )
        for before, after, summary, zeek in failures:
            with self.subTest(summary=summary, after=after, zeek=zeek), self.assertRaises(ValueError):
                verify_capture_drops(before, after, summary, zeek_source_drops=zeek)

    def test_independent_packet_decode_requires_exact_tuples_and_directional_counts(self):
        native = Flow(
            1700000000000000500,
            {"proto": "tcp", "orig_pkts": 5, "resp_pkts": 7, "orig_ip_bytes": 66, "resp_ip_bytes": 77},
            {},
            ("10.75.26.20", 44000, "10.75.26.10", 8001),
        )
        decoded = replace(native, timestamp_ns=native.timestamp_ns - 500)
        self.assertEqual(verify_packet_matches([native], [decoded], expected_flows=1), 12)
        with self.assertRaisesRegex(ValueError, "duplicate flow tuple"):
            verify_packet_matches([native, native], [decoded], expected_flows=1)
        with self.assertRaisesRegex(ValueError, "first-packet times"):
            verify_packet_matches(
                [native], [replace(decoded, timestamp_ns=decoded.timestamp_ns - 999)], expected_flows=1
            )
        inconsistent = replace(decoded, features={**decoded.features, "orig_pkts": 4, "resp_pkts": 8})
        with self.assertRaisesRegex(ValueError, "directional packet counts"):
            verify_packet_matches([native], [inconsistent], expected_flows=1)
