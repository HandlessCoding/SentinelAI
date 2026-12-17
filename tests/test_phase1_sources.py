from verification.phase1.ctu import meter, records, parts
import io
import unittest
import struct


class MeterTests(unittest.TestCase):
    def test_all(self):
        for width, f in enumerate("BHIQ", 1):
            for s, k in [(1, 2), (4, 3)]:
                for offset, expected in [(0, (2, 4, 6, 8)), (4, (2, 4, 0, 0)), (8, (0, 0, 2, 4))]:
                    seq = [2, 4, 1][:k] + ([6, 8, 1][:k] if offset == 0 else [])
                    b = struct.pack("!" + f * len(seq), *seq)
                    self.assertEqual(meter(s, width + offset, b + bytes((-len(b)) % 4)), expected)

    def test_corrupt(self):
        for args in [(1, 0, b""), (1, 2, b"1234"), (4, 2, b"")]:
            self.assertRaises(ValueError, meter, *args)
        with self.assertRaises(ValueError):
            list(records(io.BytesIO(b"\x13\0\0\x05")))
        with self.assertRaises(ValueError):
            list(parts(bytes(4)))


class SourceTests(unittest.TestCase):
    def test_day_boundary_is_not_a_capture_boundary(self):
        from verification.phase1.ton import profile
        from unittest.mock import mock_open, MagicMock

        path = MagicMock()
        data = (
            b"FLOW_START_MILLISECONDS,FLOW_END_MILLISECONDS" + b",field" * 53 + b"\n86399999,86400000,value\n"
        )
        path.open = mock_open(read_data=data)
        self.assertEqual(profile(path)["cross_day"], 1)

    def test_etag(self):
        from verification.phase1.aws import etag
        from unittest.mock import MagicMock

        p = MagicMock()
        p.open.return_value.__enter__.return_value.read.side_effect = [b"abc", b"def", b""]
        self.assertEqual(etag(p), "4c8e93283780e078db9e0c6b9b3f8043-2")

    def test_ctu_labels_are_anchored(self):
        from verification.phase1.ctu import classify

        self.assertEqual(classify("flow=From-Botnet-V42-UDP"), "botnet")
        self.assertEqual(classify("flow=To-Normal-V42"), "normal")
        for label in ("unknown-Botnet", "flow=From-Background", "flow=NotNormal"):
            self.assertEqual(classify(label), "unknown")

    def test_cached_archive_bounds(self):
        from verification.phase1.ait_host import CachedZip
        from pathlib import Path
        import tempfile

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            (path / "demo4-8.part").write_bytes(b"abcd")
            data = CachedZip(path, "demo", 8)
            with self.assertRaises(OSError):
                data.read(2)
            data.seek(-3, 2)
            self.assertEqual(data.read(), b"bcd")
