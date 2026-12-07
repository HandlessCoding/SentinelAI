"""Bounded, fixture-only DNS context demo. No scoring or database access."""

import json
from collections import Counter, defaultdict
from pathlib import Path

_FIXTURES = Path(__file__).with_name("fixtures") / "zeek_dns_context"
_MAX_ROWS = 32
_MAX_LINE = 4096
Key = tuple[str, str]


def read_fixture(path: Path) -> list[dict]:
    with path.open("rb") as source:
        rows = []
        for _ in range(_MAX_ROWS + 1):
            line = source.readline(_MAX_LINE + 1)
            if not line:
                return rows
            if len(line) > _MAX_LINE or len(rows) == _MAX_ROWS:
                break
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError("Expected a fixture record object")
            rows.append(row)
    raise ValueError("Fixture exceeds row or line limit")


def _key(row: dict) -> Key | None:
    capture, uid = row.get("capture_id"), row.get("uid")
    if isinstance(capture, str) and capture and isinstance(uid, str) and uid:
        return capture, uid
    return None


def _capture_rows(capture: str, log: str) -> list[dict]:
    # Capture identity comes from the fixture directory, not a Zeek field.
    return [row | {"capture_id": capture} for row in read_fixture(_FIXTURES / capture / log)]


def enrich_alerts(alerts: list[dict], connections: list[dict], dns: list[dict]) -> list[dict]:
    """Add DNS questions only when the alert has one exact connection match."""
    connection_counts = Counter(_key(row) for row in connections)
    queries = defaultdict(set)
    for row in dns:
        key, question = _key(row), row.get("query")
        if key is not None and connection_counts[key] == 1 and isinstance(question, str) and question:
            queries[key].add(question)
    clean_alerts = [
        {name: value for name, value in alert.items() if name != "dns_queries"} for alert in alerts
    ]
    return [
        alert | {"dns_queries": sorted(queries[key])} if (key := _key(alert)) in queries else alert
        for alert in clean_alerts
    ]


def main() -> None:
    captures = ("capture-a", "capture-b")
    alerts = read_fixture(_FIXTURES / "alerts.jsonl")
    connections = [row for capture in captures for row in _capture_rows(capture, "conn.jsonl")]
    dns = [row for capture in captures for row in _capture_rows(capture, "dns.jsonl")]
    print(json.dumps(enrich_alerts(alerts, connections, dns), indent=2))


if __name__ == "__main__":
    main()
