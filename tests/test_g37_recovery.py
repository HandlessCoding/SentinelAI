"""Check independent recovery evidence without starting a capture."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from verification.g37 import flow_identity
from verification.g37_combined import _complete_recovery_tail
from verification.g37_recovery import capture_recovery_backlog, verify_recovery_files


class RecoveryBacklogTests(unittest.TestCase):
    def test_recovery_tail_rejects_rotation_before_observation(self):
        with TemporaryDirectory() as folder:
            active = Path(folder) / "conn.log"
            active.write_bytes(b"first\nsecond\nthird\n")
            info = active.stat()
            identity = (info.st_dev, info.st_ino)
            self.assertTrue(_complete_recovery_tail(active, identity, 0))

            active.rename(active.with_name("conn.2026-11-27-12-00-00.log"))
            with self.assertRaisesRegex(ValueError, "disappeared before the recovery phase completed"):
                _complete_recovery_tail(active, identity, 0)

            active.write_bytes(b"first\nsecond\nthird\n")
            with self.assertRaisesRegex(ValueError, "rotated before the recovery phase completed"):
                _complete_recovery_tail(active, identity, 0)

    def test_records_two_generations_and_detects_changes_to_retained_evidence(self):
        with TemporaryDirectory() as folder:
            active = Path(folder) / "conn.log"
            retained = active.with_suffix(".log.1")
            first, *remaining = [
                f'{{"uid":"C{i}","ts":1700000000.123456789}}\n'.encode("ascii") for i in range(7)
            ]
            active.write_bytes(first + b"".join(remaining[:3]))
            old_stat = active.stat()
            previous = (old_stat.st_dev, old_stat.st_ino)
            active.rename(retained)
            active.write_bytes(b"".join(remaining[3:]))
            backlog = capture_recovery_backlog(
                active, previous, len(first), prior_keys={flow_identity(first).stream_key}
            )
            self.assertEqual(backlog.retained.file_identity, previous)
            self.assertNotEqual(backlog.active.file_identity, previous)
            self.assertEqual(
                [
                    line.flow.uid
                    for generation in (backlog.retained, backlog.active)
                    for line in generation.unread
                ],
                ["C1", "C2", "C3", "C4", "C5", "C6"],
            )
            self.assertEqual(backlog.retained.unread[0].start_offset, len(first))
            self.assertEqual(backlog.active.unread[0].start_offset, 0)
            self.assertEqual(backlog.active.unread[-1].end_offset, active.stat().st_size)
            self.assertEqual(backlog.unread_bytes, len(b"".join(remaining)))
            verify_recovery_files(active, backlog)
            retained.write_bytes(retained.read_bytes().replace(b'"C1"', b'"C7"'))
            with self.assertRaisesRegex(ValueError, "changed"):
                verify_recovery_files(active, backlog)

    def test_recovery_rejects_replacement_during_read_of_the_other_generation(self):
        with TemporaryDirectory() as folder:
            active = Path(folder) / "conn.log"
            retained = active.with_suffix(".log.1")
            lines = [f'{{"uid":"C{i}","ts":1700000000}}\n'.encode("ascii") for i in range(7)]
            retained.write_bytes(b"".join(lines[:4]))
            archived = retained.stat()
            active.write_bytes(b"".join(lines[4:]))
            old_identity = archived.st_dev, archived.st_ino
            proof = capture_recovery_backlog(active, old_identity, len(lines[0]), prior_keys=set())

            def replace_old_while_opening_active(path, *args, **kwargs):
                if path == active:
                    retained.rename(retained.with_name("previous.log"))
                    retained.write_bytes(b"".join(lines[:4]))
                return open(path, *args, **kwargs)

            with patch(
                "verification.g37_recovery.open", side_effect=replace_old_while_opening_active, create=True
            ):
                with self.assertRaisesRegex(ValueError, "changed while observing the other generation"):
                    verify_recovery_files(active, proof)
