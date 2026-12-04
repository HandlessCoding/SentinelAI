"""Check safe interpretation of the sensor PostgreSQL listener inventory."""

import socket
import unittest
from struct import pack
from unittest.mock import Mock

from verification.g37_isolation import RouteChangeMonitor, verify_postgresql_listener


class ListenerChecks(unittest.TestCase):
    def test_requires_exactly_the_expected_ipv4_loopback_listener(self):
        expected = 'LISTEN 0 200 127.0.0.1:5432 0.0.0.0:* users:(("postgres",pid=610,fd=4))\n'
        other = 'LISTEN 0 200 127.0.0.1:53 0.0.0.0:* users:(("systemd-resolve",pid=20,fd=4))\n'
        verify_postgresql_listener(expected + other, 5432, 610)
        for invalid in (
            "",
            expected + 'LISTEN 0 200 [::]:5433 [::]:* users:(("postgres",pid=611,fd=7))\n',
            expected.replace("127.0.0.1:", "0.0.0.0:"),
            expected.replace("127.0.0.1:", "127.0.0.2:"),
            expected.replace("postgres", "unrelated"),
            expected.replace("pid=610", "pid=611"),
            "unrecognized output",
        ):
            with self.subTest(inventory=invalid), self.assertRaisesRegex(ValueError, "loopback listener"):
                verify_postgresql_listener(invalid, 5432, 610)

    def test_pending_guest_route_event_stops_observation(self):
        reader, writer = socket.socketpair()
        with reader, writer:
            reader.setblocking(False)
            monitor = RouteChangeMonitor(reader)
            monitor.require_unchanged()
            writer.sendall(b"route event")
            with self.assertRaisesRegex(ValueError, "networking changed"):
                monitor.require_unchanged()
            with self.assertRaisesRegex(ValueError, "already failed"):
                monitor.require_unchanged()

    def test_only_standalone_kernel_promiscuity_event_on_sensor_adapter_is_allowed(self):
        def link(index=2, changed=0x100, kind=16):
            return pack("=IHHIIBBHiII", 32, kind, 0, 0, 0, 0, 0, 1, index, 4099, changed)

        allowed = (link(), (0, 1))
        watcher = Mock()
        watcher.recvfrom.side_effect = [allowed, allowed, BlockingIOError()]
        RouteChangeMonitor(watcher, capture_index=2).require_unchanged()
        for event in (
            (link(index=3), (0, 1)),
            (link(changed=0x101), (0, 1)),
            (link(kind=24), (0, 1)),
            (link() + link(kind=24), (0, 1)),
            (link(), (93, 1)),
            (link()[:-1], (0, 1)),
        ):
            with self.subTest(event=event):
                watcher.recvfrom.side_effect = [allowed, event]
                with self.assertRaisesRegex(ValueError, "networking changed"):
                    RouteChangeMonitor(watcher, capture_index=2).require_unchanged()
        watcher.recvfrom.side_effect = [allowed]
        with self.assertRaisesRegex(ValueError, "networking changed"):
            RouteChangeMonitor(watcher).require_unchanged()
