"""Consume short-lived permission from the Windows host safety monitor."""

import os
import re
from collections.abc import Callable
from contextlib import contextmanager
from secrets import token_hex
from threading import Event, Lock, Thread
from time import monotonic_ns, sleep


class HostPermit:
    def __init__(
        self,
        nonce: str,
        read: Callable[[], bytes],
        send: Callable[[bytes], None],
        *,
        lease_ns: int = 6_000_000_000,
    ):
        if re.fullmatch(r"[0-9a-f]{32}", nonce) is None or lease_ns <= 0:
            raise ValueError("Invalid G37 host permit configuration")
        self._nonce = nonce.encode("ascii")
        self._frame = re.compile(rb"G37 " + self._nonce + rb" ([0-9a-f]{16})")
        self._read = read
        self._send = send
        self._lease = lease_ns
        self._expires = None
        self._outstanding: dict[bytes, int] = {}
        self._sent_at = None
        self._pending = b""
        self._closed = False
        self._failure = None
        self._renewals = 0
        self._lock = Lock()

    def poll(self) -> bool:
        with self._lock:
            if self._closed:
                raise ValueError("G37 host permit is closed") from self._failure
            try:
                now = monotonic_ns()
                if self._expires is not None and now >= self._expires:
                    raise ValueError("G37 host permit expired")
                if self._sent_at is None or now - self._sent_at >= 500_000_000:
                    self._transmit(now)
                self._outstanding = {
                    challenge: issued
                    for challenge, issued in self._outstanding.items()
                    if now - issued < self._lease
                }
                block = self._read()
                if len(block) > 512:
                    raise ValueError("Invalid G37 host frame size")
                *lines, self._pending = (self._pending + block).split(b"\n")
                if len(self._pending) > 64:
                    raise ValueError("Invalid G37 host frame size")
                for line in lines:
                    match = self._frame.fullmatch(line)
                    if match is None:
                        raise ValueError("Invalid or repeated G37 host frame")
                    issued = self._outstanding.get(match[1])
                    if issued is None:
                        if self._expires is None:
                            continue
                        raise ValueError("Invalid or repeated G37 host frame")
                    if self._expires is None and now - issued >= self._lease // 2:
                        del self._outstanding[match[1]]
                        continue
                    self._expires = issued + self._lease
                    self._outstanding = {
                        challenge: when for challenge, when in self._outstanding.items() if when > issued
                    }
                    if now >= self._expires:
                        raise ValueError("G37 host permit expired")
                    self._renewals += 1
                return self._expires is not None
            except (OSError, ValueError) as error:
                self._closed = True
                self._failure = error
                raise

    @property
    def renewal_count(self) -> int:
        with self._lock:
            return self._renewals

    def _transmit(self, now):
        challenge = token_hex(8).encode("ascii")
        if challenge in self._outstanding:
            raise ValueError("Repeated G37 guest challenge")
        self._send(b"G37? " + self._nonce + b" " + challenge + b"\n")
        self._outstanding[challenge] = now
        self._sent_at = now

    def require_live(self) -> None:
        if not self.poll():
            raise ValueError("G37 host permit has not been received")


@contextmanager
def serial_host_permit(nonce: str, *, startup_seconds: int = 15):
    """Read the dedicated local serial channel without granting a remote command surface."""
    import termios
    import tty

    descriptor = os.open("/dev/ttyS0", os.O_RDWR | os.O_NONBLOCK | os.O_NOCTTY)
    try:
        attributes = termios.tcgetattr(descriptor)
        tty.setraw(descriptor)
        raw = termios.tcgetattr(descriptor)
        raw[2] |= termios.CLOCAL | termios.CREAD
        raw[2] &= ~getattr(termios, "CRTSCTS", 0)
        raw[4] = raw[5] = termios.B115200
        termios.tcsetattr(descriptor, termios.TCSANOW, raw)
        termios.tcflush(descriptor, termios.TCIOFLUSH)

        def read():
            try:
                return os.read(descriptor, 512)
            except BlockingIOError:
                return b""

        def send(frame):
            if os.write(descriptor, frame) != len(frame):
                raise ValueError("Incomplete G37 serial challenge write")

        permit = HostPermit(nonce, read, send)
        limit = monotonic_ns() + startup_seconds * 10**9
        try:
            while not permit.poll():
                if monotonic_ns() >= limit:
                    raise ValueError("Timed out waiting for the G37 host permit")
                sleep(0.05)
            stop = Event()

            def refresh():
                while not stop.wait(0.1):
                    try:
                        permit.require_live()
                    except (OSError, ValueError):
                        return

            watcher = Thread(target=refresh, name="g37-host-permit", daemon=True)
            watcher.start()
            try:
                yield permit
            finally:
                stop.set()
                watcher.join(timeout=1)
        finally:
            termios.tcsetattr(descriptor, termios.TCSANOW, attributes)
    finally:
        os.close(descriptor)
