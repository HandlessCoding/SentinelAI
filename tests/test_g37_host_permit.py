"""Verify loss, replay and malformed host supervision fail closed."""

import unittest
from unittest.mock import patch

from verification.g37_host_permit import HostPermit

NONCE = "0123456789abcdef0123456789abcdef"
FIRST = "1111111111111111"
SECOND = "2222222222222222"
THIRD = "3333333333333333"


def permit_frame(challenge):
    return f"G37 {NONCE} {challenge}\n".encode()


class HostPermitTests(unittest.TestCase):
    def test_split_heartbeat_and_expired_lease_cannot_be_revived_by_queued_data(self):
        frame = permit_frame(FIRST)
        pending = iter([frame[:12], frame[12:], b"", permit_frame(SECOND)])
        sent = []
        permit = HostPermit(NONCE, lambda: next(pending), sent.append, lease_ns=10)
        with (
            patch("verification.g37_host_permit.monotonic_ns", return_value=1),
            patch("verification.g37_host_permit.token_hex", side_effect=[FIRST, SECOND, THIRD]),
        ):
            self.assertFalse(permit.poll())
            self.assertTrue(permit.poll())
            permit.require_live()
        self.assertEqual(sent[0], f"G37? {NONCE} {FIRST}\n".encode())
        with patch("verification.g37_host_permit.monotonic_ns", return_value=12):
            with self.assertRaisesRegex(ValueError, "expired"):
                permit.require_live()
            with self.assertRaisesRegex(ValueError, "closed"):
                permit.require_live()

    def test_duplicate_or_foreign_frame_is_terminal(self):
        for frame in (permit_frame(FIRST), b"G37 foreign\n"):
            pending = iter([permit_frame(FIRST), frame])
            permit = HostPermit(NONCE, lambda: next(pending), lambda _: None)
            with patch("verification.g37_host_permit.token_hex", side_effect=[FIRST, SECOND]):
                self.assertTrue(permit.poll())
                with self.assertRaisesRegex(ValueError, "host frame"):
                    permit.require_live()
            with self.assertRaisesRegex(ValueError, "closed"):
                permit.require_live()

    def test_queued_reply_does_not_start_the_lease_at_delivery(self):
        pending = iter([permit_frame(FIRST), b"", permit_frame(SECOND), b""])
        permit = HostPermit(NONCE, lambda: next(pending), lambda _: None)
        with (
            patch(
                "verification.g37_host_permit.monotonic_ns",
                side_effect=[0, 1_000_000_000, 5_000_000_000, 7_000_000_000],
            ),
            patch("verification.g37_host_permit.token_hex", side_effect=[FIRST, SECOND, THIRD]),
        ):
            self.assertTrue(permit.poll())
            permit.require_live()
            permit.require_live()
            with self.assertRaisesRegex(ValueError, "expired"):
                permit.require_live()

    def test_stale_first_reply_does_not_open_the_gate(self):
        pending = iter([b"", permit_frame(FIRST)])
        permit = HostPermit(NONCE, lambda: next(pending), lambda _: None)
        with (
            patch("verification.g37_host_permit.monotonic_ns", side_effect=[0, 4_000_000_000]),
            patch("verification.g37_host_permit.token_hex", side_effect=[FIRST, SECOND]),
        ):
            self.assertFalse(permit.poll())
            self.assertFalse(permit.poll())
