"""Independent evidence helpers for G37 connected sensor verification."""

import json
import os
import stat
from dataclasses import dataclass
from decimal import Decimal
from hashlib import sha256
from pathlib import Path
from time import monotonic_ns

MAX_NATIVE_LINE_BYTES = 64 * 1024
# One fixture session produces three connection records.
MAX_POLL_BYTES = 3 * MAX_NATIVE_LINE_BYTES


@dataclass(frozen=True)
class FlowIdentity:
    uid: str
    timestamp_ns: int
    stream_key: str


@dataclass(frozen=True)
class NativeLineObservation:
    flow: FlowIdentity
    file_identity: tuple[int, int]
    start_offset: int
    end_offset: int
    last_incomplete_start_ns: int
    first_complete_end_ns: int


def open_native_log_descriptor(path: str, flags: int) -> int:
    """Open a candidate native log without following the final symlink on Linux."""
    return os.open(path, flags | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0))


class NativeLineObserver:
    """Observe an appending, unrotated native log from before its first complete line."""

    def __init__(self, path: Path):
        self.path = path
        self._file_identity: tuple[int, int] | None = None
        self._offset = 0
        self._pending = b""
        self._last_incomplete_start_ns: int | None = None
        self._last_read_window_ns: tuple[int, int] | None = None

    @property
    def last_read_window_ns(self) -> tuple[int, int] | None:
        return self._last_read_window_ns

    @property
    def has_incomplete_line(self) -> bool:
        return bool(self._pending)

    def poll(self) -> list[NativeLineObservation]:
        before = self.path.lstat()
        if not stat.S_ISREG(before.st_mode) or not before.st_ino:
            raise ValueError("Expected an identifiable regular native log")
        identity = before.st_dev, before.st_ino
        if self._file_identity not in (None, identity):
            raise ValueError("Native log changed generation during observation")
        with open(self.path, "rb", opener=open_native_log_descriptor) as stream:
            read_start_ns = monotonic_ns()
            opened = os.fstat(stream.fileno())
            if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != identity:
                raise ValueError("Native log changed generation while opening")
            available = opened.st_size - self._offset
            if available < len(self._pending):
                raise ValueError("Native log shrank during observation")
            stream.seek(self._offset)
            data = stream.read(MAX_POLL_BYTES + 1)
            read_end_ns = monotonic_ns()

        if len(data) > MAX_POLL_BYTES:
            raise ValueError("Native log exceeded the observation read limit")
        if len(data) < available or not data.startswith(self._pending):
            raise ValueError("Native log shrank or changed during observation")
        after = self.path.lstat()
        if (after.st_dev, after.st_ino) != identity or after.st_size < self._offset + len(data):
            raise ValueError("Native log changed generation or shrank during observation")
        *complete, pending = data.split(b"\n")
        if len(pending) >= MAX_NATIVE_LINE_BYTES:
            raise ValueError("Incomplete native line exceeded the observation read limit")
        last_incomplete_start_ns = self._last_incomplete_start_ns
        if complete and last_incomplete_start_ns is None:
            raise ValueError("First observation must precede complete native log lines")

        offset = self._offset
        observations: list[NativeLineObservation] = []
        for record in complete:
            end = offset + len(record) + 1
            assert last_incomplete_start_ns is not None
            observations.append(
                NativeLineObservation(
                    flow_identity(record + b"\n"),
                    identity,
                    offset,
                    end,
                    last_incomplete_start_ns,
                    read_end_ns,
                )
            )
            offset = end
        self._file_identity = identity
        self._offset = offset
        self._pending = pending
        self._last_incomplete_start_ns = read_start_ns
        self._last_read_window_ns = (read_start_ns, read_end_ns)
        return observations


def load_manifest(root: Path) -> dict:
    manifest = json.loads((root / "examples/g37_run_manifest.json").read_bytes())
    if manifest["version"] != 1:
        raise ValueError("Unsupported G37 manifest version")
    read_pinned_fixture(root, manifest)
    return manifest


def read_pinned_fixture(root: Path, manifest: dict) -> dict:
    fixture = (root / "examples/lab_benign_pilot.json").read_bytes().replace(b"\r\n", b"\n")
    if sha256(fixture).hexdigest() != manifest["fixture"]["sha256_lf"]:
        raise ValueError("G37 fixture digest differs from the run manifest")
    return json.loads(fixture)


def flow_identity(native_line: bytes) -> FlowIdentity:
    """Derive a connected sensor key without calling the worker or its Zeek parser."""
    if len(native_line) > MAX_NATIVE_LINE_BYTES:
        raise ValueError("Zeek line exceeds the connected sensor limit")
    record = json.loads(native_line, parse_float=Decimal)
    if not isinstance(record, dict):
        raise ValueError("Expected a native Zeek object")
    uid, timestamp = record.get("uid"), record.get("ts")
    if not isinstance(uid, str) or not 1 <= len(uid) <= 128 or not uid.isascii() or not uid.isalnum():
        raise ValueError("Expected a Zeek UID")
    if type(timestamp) not in {int, Decimal} or not 0 <= timestamp <= 9_999_999_999:
        raise ValueError("Expected a supported numeric first-packet timestamp")
    if timestamp and timestamp < Decimal("0.000000001"):
        raise ValueError("First-packet timestamp exceeds nanosecond precision")
    numerator, denominator = timestamp.as_integer_ratio()
    nanoseconds, remainder = divmod(numerator * 1_000_000_000, denominator)
    if remainder:
        raise ValueError("First-packet timestamp exceeds nanosecond precision")
    if nanoseconds > 2**63 - 1:
        raise ValueError("First-packet timestamp exceeds PostgreSQL bigint range")
    # The validated UID needs no JSON escaping. Source scoping is a separate database column.
    key = sha256(f'["{uid}",{nanoseconds}]'.encode("ascii")).hexdigest()
    return FlowIdentity(uid, nanoseconds, key)


def persistence_upper_bound_ns(
    last_incomplete_start: int, first_complete_end: int, committed_read_end: int
) -> int:
    """Bound complete-line availability to visibility in an independent committed read."""
    if not 0 <= last_incomplete_start <= first_complete_end <= committed_read_end:
        raise ValueError("Persistence observations must be nonnegative and ordered")
    return committed_read_end - last_incomplete_start
