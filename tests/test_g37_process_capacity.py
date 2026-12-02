"""Check process counters are attributed to a particular Linux process lifetime."""

import unittest
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from unittest.mock import patch

from verification.g37_capacity_watch import _check_oom, _kernel_cursor, process_capacity
from verification.g37_launch import require_guest_identity


class ProcessCapacityTests(unittest.TestCase):
    def test_kernel_observer_uses_supported_selector_and_detects_oom(self):
        with patch("verification.g37_capacity_watch.subprocess.run") as run:
            run.side_effect = [
                CompletedProcess([], 0, stdout="-- cursor: pinned-cursor\n"),
                CompletedProcess([], 0, stdout="kernel: oom-kill: active process\n"),
            ]
            self.assertEqual(_kernel_cursor(), "pinned-cursor")
            with self.assertRaisesRegex(ValueError, "OOM"):
                _check_oom("pinned-cursor")
        self.assertEqual([call.args[0][:2] for call in run.call_args_list], [["journalctl", "-k"]] * 2)
        self.assertIn("--after-cursor=pinned-cursor", run.call_args_list[1].args[0])

    def test_guest_identity_checks_virtualbox_smbios_byte_order(self):
        with patch(
            "verification.g37_launch.Path.read_text", return_value="201343b4-be10-ff4d-a10b-cc254a6492af\n"
        ):
            require_guest_identity("b4431320-10be-4dff-a10b-cc254a6492af")
            with self.assertRaisesRegex(ValueError, "different guest"):
                require_guest_identity("accda8c3-35be-4d24-b62c-f3b132336efc")

    def test_stat_with_spaces_and_parentheses_retains_cpu_rss_and_start_time(self):
        with TemporaryDirectory() as temporary:
            proc = Path(temporary)
            (proc / "41").mkdir()
            fields = ["S", *(str(value) for value in range(4, 25))]
            (proc / "41/stat").write_text("41 (pilot worker) (test)) " + " ".join(fields) + "\n")
            sample = process_capacity({"worker": 41, "exited": 42}, proc_root=proc, page_bytes=4096)
            self.assertEqual(
                sample["worker"],
                {"pid": 41, "start_ticks": 22, "user_ticks": 14, "system_ticks": 15, "rss_bytes": 24 * 4096},
            )
            self.assertEqual(sample["exited"], {"pid": 42, "state": "exited"})
