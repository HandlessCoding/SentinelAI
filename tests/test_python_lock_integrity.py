"""Protect the strict lock check against stale inputs, locks, and line endings."""

import tempfile
import unittest
from pathlib import Path
from shutil import copyfile

from verification.check_python_locks import FILES, INPUTS, LOCK_DIR, MANIFEST, ROOT, verify


class TestPythonLocks(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for relative in (*FILES, MANIFEST):
            copy = self.root / relative
            copy.parent.mkdir(parents=True, exist_ok=True)
            copyfile(ROOT / relative, copy)

    def test_committed_baseline_and_crlf_pass(self):
        verify(self.root)
        path = self.root / INPUTS[0]
        path.write_bytes(path.read_text(encoding="utf-8").replace("\n", "\r\n").encode("utf-8"))
        verify(self.root)

    def test_changed_direct_pin_is_rejected_even_on_refresh(self):
        path = self.root / INPUTS[0]
        path.write_text(
            path.read_text(encoding="utf-8").replace("fastapi==", "not-fastapi=="), encoding="utf-8"
        )
        with self.assertRaisesRegex(ValueError, r"expected not-fastapi=="):
            verify(self.root, refresh=True)

    def test_missing_hash_fails_without_refresh(self):
        path = self.root / LOCK_DIR / "windows-x64-runtime.txt"
        path.write_text(
            path.read_text(encoding="utf-8").replace("--hash=sha256:", "# hash was removed: "),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "missing wheel hash"):
            verify(self.root)

    def test_replaced_wheel_hash_requires_refresh(self):
        path = self.root / LOCK_DIR / "windows-x64-runtime.txt"
        contents = path.read_text(encoding="utf-8")
        offset = contents.index("--hash=sha256:") + len("--hash=sha256:")
        replacement = "1" if contents[offset] == "0" else "0"
        path.write_text(contents[:offset] + replacement + contents[offset + 1 :], encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Refresh and reverify"):
            verify(self.root)

    def test_changed_metadata_fails_digest_check(self):
        path = self.root / INPUTS[2]
        path.write_text(path.read_text(encoding="utf-8") + "\n# Changed inputs.\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Refresh and reverify"):
            verify(self.root)
        verify(self.root, refresh=True)
        verify(self.root)

    def test_dev_cannot_include_other_platform(self):
        path = self.root / LOCK_DIR / "ubuntu-24.04-x64-dev.txt"
        path.write_text(
            path.read_text(encoding="utf-8").replace(
                "ubuntu-24.04-x64-runtime.txt", "windows-x64-runtime.txt"
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "wrong lock include"):
            verify(self.root)
