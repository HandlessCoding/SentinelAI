"""Deterministic synthetic Zeek inputs and independently specified golden outputs."""

import json
from pathlib import Path
from random import Random

GOLDENS = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "zeek_parser" / "cases.json"
LINE_LIMIT = 65536
SEED = 497


def accepted(index, base, overrides):
    flow = {**base, **overrides}
    return {
        "schema_version": 1,
        "line": index,
        "outcome": "accepted",
        "flow": flow,
        "missing": [key for key in base if key not in ("uid", "timestamp_ns", "proto") and flow[key] is None],
    }


def rejected(index, reason="rejected_record"):
    return {"schema_version": 1, "line": index, "outcome": "rejected", "reason": reason}


def golden_cases():
    spec = json.loads(GOLDENS.read_text(encoding="utf-8"))
    rows, expected = [], []
    base_input, base_flow = spec["base_input"], spec["base_flow"]
    for index, (_, suffix, override) in enumerate(spec["cases"], start=1):
        rows.append((base_input + suffix + "}\n").encode("ascii"))
        expected.append(rejected(index) if override is None else accepted(index, base_flow, override))
    yield b"".join(rows), expected
    valid = (base_input + "}\n").encode("ascii")
    prefix = (base_input + ',"unused":"').encode("ascii")
    full = prefix + b"x" * (LINE_LIMIT - 3 - len(prefix)) + b'"}\n'
    assert len(full) == LINE_LIMIT
    yield (
        valid[:-1]
        + b"\r\n"
        + full
        + b" "
        + full
        + b"x" * (LINE_LIMIT * 5)
        + b"\n"
        + valid
        + b"\n[]\n{\xff}\n{",
        [
            accepted(1, base_flow, {}),
            accepted(2, base_flow, {}),
            rejected(3, "oversized_line"),
            rejected(4, "oversized_line"),
            accepted(5, base_flow, {}),
            rejected(6),
            rejected(7),
            rejected(8),
            rejected(9, "incomplete_line"),
        ],
    )
    yield b"x" * (LINE_LIMIT + 1), [rejected(1, "oversized_line")]
    yield b"", []
    yield (
        (base_input + ',"uid":"' + "A" * 128 + '"}\n' + base_input + ',"uid":"' + "A" * 129 + '"}\n').encode(
            "ascii"
        ),
        [accepted(1, base_flow, {"uid": "A" * 128}), rejected(2)],
    )


def benchmark_rows(count):
    """Distinct bounded records on documentation addresses; no PCAP or network dependency."""
    rng = Random(SEED)
    for index in range(count):
        if index % 29 == 28:
            yield b'{"malformed":}\n'
            continue
        yield (
            json.dumps(
                {
                    "ts": 1_700_000_000 + index,
                    "duration": 123e-6,
                    "uid": f"Fixture{index}",
                    "proto": ("tcp", "udp", "icmp")[index % 3],
                    "conn_state": "SF",
                    "id.orig_h": f"192.0.2.{index % 253 + 1}",
                    "id.resp_h": "2001:db8::42",
                    "id.orig_p": rng.randrange(1024, 65536),
                    "id.resp_p": 443,
                    "orig_pkts": rng.randrange(1, 8),
                    "resp_pkts": index % 8,
                },
                separators=(",", ":"),
            )
            + "\n"
        ).encode("ascii")
