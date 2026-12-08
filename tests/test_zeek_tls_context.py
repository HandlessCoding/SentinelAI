import unittest
from verification.zeek_tls_context import TlsContext, join_tls


class TlsContextTests(unittest.TestCase):
    def setUp(self):
        self.ref = {"capture_id": "a", "uid": "same"}
        self.other = {"capture_id": "b", "uid": "same"}
        self.row = self.ref | {"version": "TLSv13", "established": True, "server_name": "private.invalid"}

    def test_exact_scope_and_minimized_result(self):
        result = join_tls([self.ref, self.other], [self.ref, self.other], [self.row])
        self.assertEqual(result, [TlsContext("TLSv13", True), None])
        self.assertNotIn("private.invalid", repr(result))

    def test_ambiguous_and_missing_matches(self):
        for connections, rows in [
            ([self.ref, self.ref], [self.row]),
            ([self.ref], [self.row, self.row]),
            ([], [self.row]),
            ([self.ref], []),
        ]:
            with self.subTest(connections=connections, rows=rows):
                self.assertEqual(join_tls([self.ref], connections, rows), [None])

    def test_unknown_and_failed_handshake_are_distinct(self):
        unknown = self.ref | {"version": ["unknown"], "established": 0}
        failed = self.ref | {"version": None, "established": False}
        self.assertEqual(join_tls([self.ref], [self.ref], [unknown]), [None])
        self.assertEqual(join_tls([self.ref], [self.ref], [failed]), [TlsContext(None, False)])

    def test_bounds(self):
        with self.assertRaisesRegex(ValueError, "row limit"):
            join_tls([self.ref] * 33, [], [])


if __name__ == "__main__":
    unittest.main()
