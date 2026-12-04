"""Check that only the admitted fixture can produce a completion receipt."""

import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from ml.lab_benign import CLIENT, HTTP_PORT, SENSOR, UDP_PORT, plan, utc_now
from ml.lab_benign_audit import evidence_key
from ml.lab_registry import read_object
from verification.g37_fixture import PilotFixture


class PilotFixtureTests(unittest.TestCase):
    def test_requires_phase_order_connection_pinning_and_complete_peer_evidence(self):
        root = Path(__file__).resolve().parents[1]
        sessions = plan(read_object(root / "examples/lab_benign_pilot.json"))
        capture, (_, groups) = next(iter(sessions.items()))
        proof = {"role": "client", "local": CLIENT, "no_route": ["host"], "forwarding": False}
        with (
            patch("verification.g37_fixture.verify_isolation", return_value={"no_route": ["host"]}),
            patch("verification.g37_fixture.sleep"),
            patch("verification.g37_fixture_gate.monotonic_ns", return_value=1),
        ):
            fixture = PilotFixture(sessions, {}, lambda: None)
            fixture.gate.admit(capture, 0)
            fixture.start(capture, proof)
            first = groups[0][0]
            reply = Mock()
            with self.assertRaisesRegex(ValueError, "Unexpected"):
                fixture.exchange(
                    "previous~" + first.id,
                    first.method,
                    first.request,
                    [CLIENT, 40000, SENSOR, HTTP_PORT],
                    reply,
                )
            reply.assert_not_called()
            events = []
            for index, group in enumerate(groups):
                port = UDP_PORT if group[0].method == "udp" else HTTP_PORT
                endpoints = [CLIENT, 40000 + index, SENSOR, port]
                for tx in group:
                    if not tx.last:
                        with self.assertRaisesRegex(ValueError, "Unexpected"):
                            fixture.exchange(
                                f"{capture}~{group[-1].id}",
                                group[-1].method,
                                group[-1].request,
                                endpoints,
                                reply,
                            )
                    fixture.exchange(f"{capture}~{tx.id}", tx.method, tx.request, endpoints, reply)
                    events.append(
                        {
                            "id": tx.id,
                            "endpoints": endpoints,
                            **evidence_key(tx),
                            "start": utc_now(),
                            "end": utc_now(),
                        }
                    )
            with self.assertRaisesRegex(ValueError, "admitted scope"):
                fixture.finish(capture, {"capture_id": capture, "isolation": proof, "events": []})
            self.assertIsNone(fixture.result(capture))
            fixture.finish(capture, {"capture_id": capture, "isolation": proof, "events": events})
            self.assertEqual(len(fixture.result(capture).service_events), 5)
