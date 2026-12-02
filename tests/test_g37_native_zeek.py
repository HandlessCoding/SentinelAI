"""Check that the native capture process must be ready before admitting traffic."""

import unittest
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

from verification.g37_native_zeek import native_zeek_process, recovery_rotation_time, retain_native_generation


class NativeZeekProcessTests(unittest.TestCase):
    def test_recovery_rotation_uses_a_whole_utc_minute_across_midnight(self):
        started = datetime(2026, 12, 2, 23, 56, 1, tzinfo=UTC)
        self.assertEqual(
            recovery_rotation_time(started.timestamp(), 180),
            datetime(2026, 12, 3, 0, 2, tzinfo=UTC),
        )
        self.assertEqual(
            recovery_rotation_time(started.timestamp() - 1, 180),
            datetime(2026, 12, 3, 0, 1, tzinfo=UTC),
        )

    def test_isolation_failure_after_version_probe_prevents_capture_launch(self):
        with TemporaryDirectory() as folder:
            workspace = Path(folder) / "zeek"
            isolation = MagicMock(side_effect=[None, ValueError("route changed")])
            with (
                patch("verification.g37_native_zeek.subprocess.run") as version,
                patch("verification.g37_native_zeek.subprocess.Popen") as launch,
            ):
                version.return_value.stdout = "/opt/zeek/bin/zeek version 8.0.11\n"
                with self.assertRaisesRegex(ValueError, "route changed"):
                    with native_zeek_process(
                        workspace, version="8.0.11", rotation_seconds=360, require_isolation=isolation
                    ):
                        self.fail("No traffic may start after isolation fails")
                launch.assert_not_called()

    def test_retained_generation_preserves_the_closed_inode_and_refuses_overwrite(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            closed = root / "conn.2026-11-25-22-59-33.log"
            active = root / "conn.log"
            retained = root / "conn.log.1"
            closed.write_bytes(b"closed native records\n")
            active.write_bytes(b"")
            info = closed.stat()
            identity = info.st_dev, info.st_ino

            retained.write_bytes(b"previous evidence")
            with self.assertRaises(FileExistsError):
                retain_native_generation(root, identity)
            self.assertEqual(retained.read_bytes(), b"previous evidence")
            retained.rename(root / "prior-evidence")
            self.assertEqual(retain_native_generation(root, identity), retained)
            self.assertFalse(closed.exists())
            self.assertEqual(retained.read_bytes(), b"closed native records\n")
            self.assertEqual((retained.stat().st_dev, retained.stat().st_ino), identity)

    def test_waits_for_the_lab_packet_source_and_stops_only_the_owned_process(self):
        with TemporaryDirectory() as folder:
            workspace = Path(folder) / "zeek"
            child = MagicMock()
            child.poll.return_value = None
            child.wait.return_value = 0

            def launch(command, *, cwd, stdout, env, **_):
                self.assertEqual(command[:4], ["/opt/zeek/bin/zeek", "-i", "lab0", "-f"])
                self.assertEqual(
                    command[4], "host 10.75.26.20 and host 10.75.26.10 and (tcp port 8001 or udp port 8053)"
                )
                self.assertEqual(cwd, workspace)
                self.assertEqual(
                    command[-2:], ["Log::default_rotation_interval=3600secs", "log_rotate_base_time=00:01"]
                )
                self.assertEqual(env["TZ"], "UTC")
                self.assertEqual((workspace / "conn.log").read_bytes(), b"")
                stdout.write(b"<params>, line 1: listening on lab0\n")
                stdout.flush()
                return child

            with (
                patch("verification.g37_native_zeek.subprocess.run") as version,
                patch("verification.g37_native_zeek.subprocess.Popen", side_effect=launch),
            ):
                version.return_value.stdout = "/opt/zeek/bin/zeek version 8.0.11\n"
                with native_zeek_process(
                    workspace,
                    version="8.0.11",
                    rotation_seconds=3600,
                    require_isolation=lambda: None,
                    rotation_at=datetime(2026, 12, 3, 0, 1, tzinfo=UTC),
                ) as owned:
                    self.assertIs(owned, child)
                    child.terminate.assert_not_called()
            child.terminate.assert_called_once_with()
            child.wait.assert_called_once_with(timeout=10)
