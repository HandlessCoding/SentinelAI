import socket
import struct
import unittest
from verification.phase1.ctu_bro import compare, reverse


class Parity(unittest.TestCase):
    header = (
        "#fields\tts\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\torig_pkts\tresp_pkts\tmissed_bytes"
    )
    row = "11.100001\t192.0.2.1\t12\t192.0.2.2\t34\ttcp\t5\t2\t0"
    key = (
        socket.inet_pton(socket.AF_INET, "192.0.2.1")
        + socket.inet_pton(socket.AF_INET, "192.0.2.2")
        + struct.pack("!BHH", 6, 12, 34),
        11,
        100001,
    )

    def test_match_reject(self):
        records = {self.key: ("botnet", 5, 2)}
        for outcome, line in [
            ("exact", self.row),
            ("unmatched", self.row.replace("100001", "100002")),
            ("packet_disagree", self.row.replace("\t5", "\t6")),
            ("incomplete", self.row[:-1] + "9"),
        ]:
            self.assertEqual(compare(records, [self.header, line])["botnet_" + outcome], 1)
        self.assertEqual(compare(records, [self.header, self.row, self.row])["botnet_ambiguous"], 1)
        records = {reverse(self.key): ("normal", 2, 5)}
        self.assertEqual(compare(records, [self.header, self.row])["normal_reverse"], 1)
        records[self.key] = ("botnet", 5, 2)
        self.assertEqual(compare(records, [self.header, self.row])["normal_ambiguous"], 1)

    def test_callback(self):
        calls = []
        records = {self.key: ("botnet", 5, 2)}
        for lines in [[self.row, self.row], [self.row[:-1] + "9"], [self.row]]:
            compare(records, [self.header, *lines], on_exact=lambda key, tag: calls.append((key, tag)))
        self.assertEqual(calls, [(min(self.key, reverse(self.key)), "botnet")])

    def test_malformed(self):
        for lines in ([], [self.row], [self.header, "bad"], [self.header + "\tts", self.row]):
            with self.assertRaises(ValueError):
                compare({}, lines)
