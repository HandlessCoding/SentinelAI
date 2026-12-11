"""Standalone Python reference for the synthetic Zeek parser comparison."""

import json
import sys
from collections.abc import Iterable, Iterator
from decimal import Decimal
from hashlib import sha256
from ipaddress import IPv6Address
from itertools import zip_longest
from typing import BinaryIO

from backend.zeek_ingest import flow_values
from backend.zeek_stream import MAX_LINE_BYTES
from ml.lab_zeek import COUNTERS, parse_flow
from verification.zeek_parser.contract import same_output

REFERENCE_REVISION = "c77280f74b8bd0e9c17add5c17eb40ed3da3433e"
OPTIONAL_FIELDS = (
    "duration_ns",
    "conn_state",
    "service",
    "history",
    "orig_host",
    "orig_port",
    "resp_host",
    "resp_port",
    *COUNTERS,
)
DECIMAL_FIELDS = frozenset(("timestamp_ns", "duration_ns", *COUNTERS))
FLOW_FIELDS = ("timestamp_ns", "proto", *OPTIONAL_FIELDS)


def frames(stream: BinaryIO) -> Iterator[bytes | str]:
    """Read finite UTF-8 input in bounded chunks without retaining oversized lines."""
    while raw := stream.readline(MAX_LINE_BYTES + 1):
        if len(raw) > MAX_LINE_BYTES:
            while not raw.endswith(b"\n"):
                raw = stream.readline(MAX_LINE_BYTES + 1)
                if not raw:
                    break
            yield "oversized_line"
        elif not raw.endswith(b"\n"):
            yield "incomplete_line"
        else:
            yield raw


def _project_host(value: str | None) -> str | None:
    """Keep the frozen v1 representation of mapped IPv6 in offline comparisons."""
    if value is None or ":" not in value:
        return value
    mapped = IPv6Address(value).ipv4_mapped
    if mapped is None:
        return value
    tail = int(mapped)
    return f"::ffff:{tail >> 16:x}:{tail & 0xFFFF:x}"


def project(stored: dict, uid: str) -> dict:
    flow = {
        name: str(stored[name]) if name in DECIMAL_FIELDS and stored[name] is not None else stored[name]
        for name in FLOW_FIELDS
    }
    flow["orig_host"] = _project_host(flow["orig_host"])
    flow["resp_host"] = _project_host(flow["resp_host"])
    return {"uid": uid, **flow}


def normalize(raw: bytes) -> dict:
    row = json.loads(raw.decode("utf-8"), parse_float=Decimal, parse_constant=Decimal)
    if not isinstance(row, dict):
        raise ValueError("expected one record")
    uid = row.get("uid")
    if not isinstance(uid, str) or not 1 <= len(uid) <= 128 or not uid.isascii() or not uid.isalnum():
        raise ValueError("invalid UID")
    stored = flow_values("synthetic-parser", 1, parse_flow(row), ("unknown", None, "unreviewed_stream"))
    return project(stored, uid)


def results(stream: BinaryIO) -> Iterator[dict]:
    for index, frame in enumerate(frames(stream), start=1):
        base = {"schema_version": 1, "line": index}
        if isinstance(frame, str):
            yield {**base, "outcome": "rejected", "reason": frame}
            continue
        try:
            flow = normalize(frame)
        except (ValueError, ArithmeticError, RecursionError):
            yield {**base, "outcome": "rejected", "reason": "rejected_record"}
            continue
        yield {
            **base,
            "outcome": "accepted",
            "flow": flow,
            "missing": [name for name in OPTIONAL_FIELDS if flow[name] is None],
        }


def encode(item: dict) -> bytes:
    return json.dumps(item, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n"


def verify_output(observed: Iterable[dict], expected: Iterable[dict]) -> int:
    """Compare in order and do not leak individual values on failure."""
    missing = object()
    count = 0
    for count, (got, want) in enumerate(zip_longest(observed, expected, fillvalue=missing), start=1):
        if got is missing or want is missing or not same_output(got, want):
            raise ValueError(f"parser output mismatch at line {count}")
    return count


def fixture_digest(cases: Iterable[tuple[bytes, list[dict]]]) -> str:
    digest = sha256()
    for data, _ in cases:
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
    return digest.hexdigest()


def main() -> int:
    try:
        for item in results(sys.stdin.buffer):
            sys.stdout.buffer.write(encode(item))
        sys.stdout.buffer.flush()
    except OSError:
        print("reference I/O failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
