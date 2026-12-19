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

    def test_inventory_does_not_grant_development_access(self):
        from verification.phase1.aws import inventory

        self.assertEqual(inventory(), dict(day_pairs=7, role="reserved", row_linkage=False))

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


class SupplementTests(unittest.TestCase):
    def test_quarantine_entire_repeated_key(self):
        from verification.phase1.supplement import summarize

        counts = summarize(
            {1: [("x", "benign"), ("y", "initial")], 2: [("x", "unknown")], 3: [("x", "initial")]}
        )
        self.assertEqual(counts["benign"], 0)
        self.assertEqual(counts["initial"], 1)
        self.assertEqual(counts["cross_capture_keys"], 1)
        self.assertEqual(counts["conflicting_keys"], 1)

    def test_packet_pair_bounds(self):
        from verification.phase1.supplement import packets

        self.assertTrue(packets("0", "4294967295"))
        for bad in ["-1", "4294967296", "", "0", "1.2"]:
            self.assertFalse(packets(bad, "0"))

    def test_iot_repeated_and_unknown_rows(self):
        from verification.phase1 import iot_screen
        import tempfile
        import zipfile
        import hashlib
        from pathlib import Path
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "all_attacks_logs.json").write_text(
                '{"attack_type":"scanning","start_time_utc":"1970-01-01T00:00:01Z","end_time_utc":"1970-01-01T00:00:02Z"}'
            )
            header = ",".join("col" + str(i) for i in range(21))

            def row(t, label):
                return f"{t},uid,a,1,b,2,tcp,service,0,0,0,1,1,1,{label},conn,x,x,x,x,x"

            with zipfile.ZipFile(root / "iot_dataset_v7.zip", "w") as z:
                z.writestr(
                    "iot_dataset_v7.csv",
                    "\n".join(
                        [
                            header,
                            row(1, "scanning"),
                            row(1, "scanning"),
                            row(2, "private"),
                            row(1.5, "scanning"),
                        ]
                    ),
                )
            with self.assertRaisesRegex(ValueError, "schema"):
                iot_screen.screen(root)
            with (
                patch.object(iot_screen, "EXPECTED", 4),
                patch.object(iot_screen, "SCHEMA", hashlib.sha256(header.encode()).hexdigest()),
            ):
                report = iot_screen.screen(root)
                self.assertEqual(report["provisional"], {"scanning": 1})
                self.assertEqual(report["counts"]["unresolved_or_repeated"], 3)
                (root / "all_attacks_logs.json").write_text("bad")
                with self.assertRaisesRegex(ValueError, "timeline"):
                    iot_screen.screen(root)
