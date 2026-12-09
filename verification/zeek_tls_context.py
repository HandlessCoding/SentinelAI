"""Offline synthetic TLS context. No scoring, network, database, or file execution."""

from collections import Counter
from typing import NamedTuple

TLS_VERSIONS = frozenset({"TLSv10", "TLSv11", "TLSv12", "TLSv13", "DTLSv10", "DTLSv12"})
MAX_ROWS = 32


class TlsContext(NamedTuple):
    version: str | None
    established: bool | None


def _key(record: dict) -> tuple[str, str] | None:
    capture = record.get("capture_id")
    uid = record.get("uid")
    if isinstance(capture, str) and 0 < len(capture) <= 128 and isinstance(uid, str) and 0 < len(uid) <= 128:
        return capture, uid
    return None


def join_tls(alerts: list[dict], connections: list[dict], tls_rows: list[dict]) -> list[TlsContext | None]:
    """Match only on unique capture and UID within this bounded synthetic input."""
    if max(len(alerts), len(connections), len(tls_rows)) > MAX_ROWS:
        raise ValueError("TLS fixture exceeds row limit")
    connection_counts = Counter(map(_key, connections))
    tls_counts = Counter(map(_key, tls_rows))
    evidence: dict[tuple[str, str], TlsContext] = {}
    for row in tls_rows:
        key = _key(row)
        if key is None or connection_counts[key] != 1 or tls_counts[key] != 1:
            continue
        version = row.get("version")
        known = version if isinstance(version, str) and version in TLS_VERSIONS else None
        raw_state = row.get("established")
        state = raw_state if isinstance(raw_state, bool) else None
        if known is not None or state is not None:
            evidence[key] = TlsContext(known, state)

    return [evidence[key] if (key := _key(alert)) in evidence else None for alert in alerts]


if __name__ == "__main__":
    import json

    a = {"capture_id": "synthetic-a", "uid": "EXAMPLE"}
    b = a | {"capture_id": "synthetic-b"}
    demo = join_tls([a, b], [a, b], [a | {"version": "TLSv13", "established": True}])
    print(json.dumps([x._asdict() if x is not None else None for x in demo], indent=2))
