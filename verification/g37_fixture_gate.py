"""Admit only the scheduled benign fixture on the sensor's monotonic clock."""

from threading import Condition
from time import monotonic_ns


class FixtureGate:
    def __init__(self, phases: tuple[str, ...], *, launch_within_seconds: int, completion_seconds: int = 180):
        if (
            not phases
            or len(set(phases)) != len(phases)
            or min(launch_within_seconds, completion_seconds) <= 0
        ):
            raise ValueError("Fixture phases must be unique and have a positive launch window")
        self._phases = phases
        self._index = 0
        self._launch_ns = launch_within_seconds * 10**9
        self._completion_ns = completion_seconds * 10**9
        self._admitted_ns: int | None = None
        self._started_ns: int | None = None
        self._closed = False
        self._lock = Condition()

    def _matches(self, phase: str) -> bool:
        return not self._closed and self._index < len(self._phases) and phase == self._phases[self._index]

    def admit(self, phase: str, started_ns: int) -> None:
        with self._lock:
            if not self._matches(phase) or self._admitted_ns is not None or started_ns < 0:
                raise ValueError("Unexpected fixture admission")
            self._admitted_ns = started_ns
            self._lock.notify_all()

    def ready(self) -> str | None:
        with self._lock:
            return self._ready()

    def _ready(self) -> str | None:
        now = monotonic_ns()
        if (
            not self._closed
            and self._admitted_ns is not None
            and self._started_ns is None
            and self._admitted_ns <= now <= self._admitted_ns + self._launch_ns
        ):
            return self._phases[self._index]
        return None

    def wait_ready(self, seconds: float) -> str | None:
        with self._lock:
            self._lock.wait_for(lambda: self._closed or self._ready() is not None, timeout=seconds)
            if self._closed:
                raise ValueError("The pilot fixture has been revoked")
            return self._ready()

    def revoke(self) -> None:
        with self._lock:
            self._closed = True
            self._lock.notify_all()

    def require_active(self, phase: str, *, first: bool = False) -> None:
        with self._lock:
            if not self._matches(phase) or self._started_ns is None:
                raise ValueError("No fixture phase was admitted")
            if monotonic_ns() > self._started_ns + self._completion_ns:
                raise ValueError("Fixture completion window elapsed")
            if first and monotonic_ns() > self._admitted_ns + self._launch_ns:
                raise ValueError("First fixture transaction missed its launch window")

    def start(self, phase: str) -> None:
        with self._lock:
            if not self._matches(phase) or self._admitted_ns is None or self._started_ns is not None:
                raise ValueError("Unexpected fixture start")
            now = monotonic_ns()
            if not self._admitted_ns <= now <= self._admitted_ns + self._launch_ns:
                raise ValueError("Fixture launch window elapsed or has not begun")
            self._started_ns = now

    def finish(self, phase: str) -> int:
        with self._lock:
            if not self._matches(phase) or self._started_ns is None:
                raise ValueError("Unexpected fixture completion")
            if monotonic_ns() > self._started_ns + self._completion_ns:
                raise ValueError("Fixture completion window elapsed")
            started = self._started_ns
            self._index += 1
            self._admitted_ns = None
            self._started_ns = None
            return started
