"""Read the sensor's PostgreSQL listeners and monitor guest route changes."""

import os
import re
import socket
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from struct import Struct
from threading import Lock

# Linux rtnetlink groups LINK, IPv4/IPv6 addresses and routes, and IPv4/IPv6 rules.
_ROUTE_GROUPS = sum(1 << (group - 1) for group in (1, 5, 7, 8, 9, 11, 19))
_SOCKET_OWNER = re.compile(r'\("([^"]+)",pid=(\d+),fd=\d+\)')
_NETLINK_LINK = Struct("=IHHIIBBHiII")
_RTM_NEWLINK = 16
_IFF_PROMISC = 0x100


def _expected_listener(port: int) -> str:
    if not 1 <= port <= 65535:
        raise ValueError("Invalid PostgreSQL listener port")
    return f"127.0.0.1:{port}"


def verify_postgresql_listener(inventory: str, port: int, postmaster_pid: int) -> None:
    expected = _expected_listener(port)
    if postmaster_pid <= 0:
        raise ValueError("Invalid approved PostgreSQL process")
    listeners = []
    for entry in inventory.splitlines():
        fields = entry.split(maxsplit=5)
        if len(fields) != 6 or fields[0] != "LISTEN" or not fields[5].startswith("users:("):
            raise ValueError("Cannot verify the PostgreSQL loopback listener ownership")
        owners = {(name, int(pid)) for name, pid in _SOCKET_OWNER.findall(fields[5])}
        if not owners:
            raise ValueError("Cannot verify the PostgreSQL loopback listener ownership")
        address = fields[3]
        if address == expected or any(name == "postgres" or pid == postmaster_pid for name, pid in owners):
            listeners.append((address, owners))
    if listeners != [(expected, {("postgres", postmaster_pid)})]:
        raise ValueError(
            "Expected exactly one IPv4 loopback listener owned by the approved PostgreSQL process"
        )


def observe_postgresql_listener(port: int, postmaster_pid: int) -> str:
    """Read process ownership for all guest TCP listeners and verify the approved postmaster."""
    _expected_listener(port)
    if os.geteuid() != 0:
        raise ValueError("Listener inspection requires visible guest process ownership")
    result = subprocess.run(["ss", "-H", "-lntp"], capture_output=True, check=True, text=True, timeout=2)
    verify_postgresql_listener(result.stdout, port, postmaster_pid)
    return result.stdout


class RouteChangeMonitor:
    def __init__(self, watcher: socket.socket, capture_index: int | None = None):
        self._watcher = watcher
        self._capture_index = capture_index
        self._failed = False
        self._lock = Lock()

    def _is_collector_event(self, message: bytes, sender: tuple[int, int]) -> bool:
        if self._capture_index is None or sender != (0, 1) or len(message) < _NETLINK_LINK.size:
            return False
        length, kind, flags, sequence, pid, _, _, _, index, _, changed = _NETLINK_LINK.unpack_from(message)
        # Zeek/libpcap toggles this guest flag. The host independently denies
        # promiscuous forwarding. A bundled event or another change stops capture.
        return (
            length == len(message)
            and kind == _RTM_NEWLINK
            and flags == sequence == pid == 0
            and index == self._capture_index
            and changed == _IFF_PROMISC
        )

    def require_unchanged(self) -> None:
        """Reject topology changes, missing events, and unexpected link notifications."""
        with self._lock:
            if self._failed:
                raise ValueError("Guest route monitoring has already failed")
            try:
                for _ in range(16):
                    message, sender = self._watcher.recvfrom(65537)
                    if len(message) >= 65537 or not self._is_collector_event(message, sender):
                        break
            except BlockingIOError:
                return
            except OSError:
                self._failed = True
                raise
            self._failed = True
            raise ValueError("Guest networking changed while observing the pilot")


@contextmanager
def route_change_monitor(*, capture_interface: str | None = None) -> Iterator[RouteChangeMonitor]:
    """Subscribe before the boundary snapshot so changes cannot be missed at startup."""
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as watcher:
        watcher.bind((0, _ROUTE_GROUPS))
        watcher.setblocking(False)
        capture_index = None if capture_interface is None else socket.if_nametoindex(capture_interface)
        yield RouteChangeMonitor(watcher, capture_index)
