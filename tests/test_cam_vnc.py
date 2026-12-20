"""Synthetic evidence checks without source data."""

import unittest

from verification.phase1.cam_vnc import executions, matches, utc


class EvidenceTests(unittest.TestCase):
    def test_oversized_count(self):
        self.assertEqual(executions([b'type=EXECVE msg=audit(1.1:7) argc=9999999999 a0="A"']), [])

    def test_success_needs_matching_event(self):
        event = b'type=EXECVE msg=audit(1.1:7) argc=2 a0="A" a1=42'
        ok = b"type=SYSCALL msg=audit(1.1:7) arch=c000003e syscall=59 success=yes"
        self.assertEqual(executions([ok, event]), [(1.1, b"A B")])
        for other in (
            ok.replace(b":7", b":8"),
            ok.replace(b"yes", b"no"),
            ok.replace(b"59", b"58"),
            ok.replace(b"1.1", b"1.2"),
        ):
            self.assertEqual(executions([other, event]), [])
        self.assertEqual(executions([ok, event.replace(b"argc=2", b"argc=3")]), [])

    def test_submission_requires_unique_in_session_match(self):
        text = {"start-datetime": "1970-01-01T00:00:01", "parameters": {"input": "A B"}}
        key = {
            "start-datetime": "1970-01-01T00:00:02",
            "cmd": "key",
            "parameters": {"key": "Enter"},
        }
        steps = [text, key]
        hit = (2.1, b"A B")
        self.assertEqual(matches(steps, [hit], 0, 4), 1)
        self.assertEqual(matches(steps, [hit, (2.2, b"A B")], 0, 4), 0)
        self.assertEqual(matches(steps, [hit], 0, 2), 0)
        self.assertEqual(matches(steps, [(3.1, b"A B")], 0, 4), 0)
        self.assertEqual(matches(steps, [(2.1, b"A C")], 0, 4), 0)
        self.assertEqual(matches(steps, [hit], 1.1, 4), 0)
        key["parameters"]["key"] = "Tab"
        self.assertEqual(matches(steps, [hit], 0, 4), 0)

    def test_utc_clock(self):
        self.assertEqual(utc("1970-01-01T00:00:01"), utc("1970-01-01T01:00:01+01:00"))
