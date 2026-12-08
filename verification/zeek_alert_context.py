"""Offline exact-match context for bundled Zeek fixtures; no API, DB or scoring."""

import json
import re
from collections import Counter

from verification.zeek_dns_context import _FIXTURES, _capture_rows, enrich_alerts, read_fixture
from verification.zeek_tls_context import join_tls

MAX_ROWS = 32
MAX_DNS_QUESTIONS = 4
EXAMPLE_NAME = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+example", re.ASCII)


def _identifier(value: object) -> str | None:
    return value if isinstance(value, str) and 0 < len(value) <= 128 else None


def _alert_key(row: dict) -> tuple[str, str, int] | None:
    alert_id = _identifier(row.get("id"))
    batch = _identifier(row.get("batch_id"))
    index = row.get("record_index")
    if alert_id is not None and batch is not None and type(index) is int and 0 <= index < 100:
        return alert_id, batch, index
    return None


def _flow_key(row: dict) -> tuple[str, int, str] | None:
    capture = _identifier(row.get("capture_id"))
    uid = _identifier(row.get("uid"))
    source_row = row.get("source_row")
    if capture is not None and uid is not None and type(source_row) is int and source_row > 0:
        return capture, source_row, uid
    return None


def _capture_uid(row: dict) -> tuple[str, str] | None:
    capture = _identifier(row.get("capture_id"))
    uid = _identifier(row.get("uid"))
    return (capture, uid) if capture and uid else None


def _verified_flows(connections: list[dict]) -> set[tuple[str, int, str]]:
    by_uid = Counter(_capture_uid(row) for row in connections)
    source = [_flow_key(row) for row in connections]
    by_row = Counter((flow[0], flow[1]) for flow in source if flow is not None)
    return {
        (capture, ordinal, uid)
        for capture, ordinal, uid in filter(None, source)
        if by_uid[capture, uid] == by_row[capture, ordinal] == 1
    }


def _verified_receipts(alerts: list[dict], receipts: list[dict], connections: list[dict]) -> dict:
    """Only a separate trusted fixture receipt may link an alert to a flow."""
    by_alert = Counter(map(_alert_key, alerts))
    by_receipt = Counter(map(_alert_key, receipts))
    flows = _verified_flows(connections)
    return {
        key: {"capture_id": flow[0], "uid": flow[2]}
        for receipt in receipts
        if (key := _alert_key(receipt)) is not None
        and by_alert[key] == by_receipt[key] == 1
        and (flow := _flow_key(receipt)) in flows
    }


def _synthetic_query(value: object) -> str | None:
    if not isinstance(value, str) or not 0 < len(value) <= 253 or not value.isascii():
        return None
    name = value.lower().removesuffix(".")
    return name if EXAMPLE_NAME.fullmatch(name) else None


def _evidence(dns_match: dict, tls_match) -> dict | None:
    names = dns_match.get("dns_queries", [])[:MAX_DNS_QUESTIONS]
    if not names and tls_match is None:
        return None
    return {"dns_queries": names, "tls": tls_match._asdict() if tls_match else None}


def _score(value: object) -> float | int | None:
    if type(value) in (int, float) and 0 <= value <= 1:
        return value
    return None


def combine(
    alerts: list[dict],
    trusted_fixture_receipts: list[dict],
    connections: list[dict],
    dns: list[dict],
    tls: list[dict],
) -> list[dict]:
    """Join bounded, already parsed synthetic rows, not untrusted client claims."""
    if max(map(len, (alerts, trusted_fixture_receipts, connections, dns, tls))) > MAX_ROWS:
        raise ValueError("Offline context fixture exceeds row limit")
    receipts = _verified_receipts(alerts, trusted_fixture_receipts, connections)
    pairs = [receipts.get(_alert_key(alert), {}) for alert in alerts]
    safe_dns = [row | {"query": name} for row in dns if (name := _synthetic_query(row.get("query")))]
    matched_dns = enrich_alerts(pairs, connections, safe_dns)
    matched_tls = join_tls(pairs, connections, tls)
    return [
        {
            "id": _identifier(alert.get("id")),
            "score": _score(alert.get("score")),
            "evidence": _evidence(dns_match, tls_match),
        }
        for alert, dns_match, tls_match in zip(alerts, matched_dns, matched_tls, strict=True)
    ]


def _fixture_connections() -> list[dict]:
    captures = ("capture-a", "capture-b")
    return [
        row | {"source_row": index}
        for capture in captures
        for index, row in enumerate(_capture_rows(capture, "conn.jsonl"), start=1)
    ]


def main() -> None:
    alerts = [
        row | {"batch_id": "fixture-batch", "record_index": index}
        for index, row in enumerate(read_fixture(_FIXTURES / "alerts.jsonl"))
    ]
    alerts.append({"id": "tls-matched", "batch_id": "fixture-batch", "record_index": 5, "score": 0.4})
    connections = _fixture_connections()
    connections.append({"capture_id": "capture-a", "source_row": 5, "uid": "CTls", "proto": "tcp"})
    receipts = read_fixture(_FIXTURES / "alert_context_receipts.jsonl")
    dns = [row for capture in ("capture-a", "capture-b") for row in _capture_rows(capture, "dns.jsonl")]
    tls = _capture_rows("capture-a", "ssl.jsonl") + _capture_rows("capture-b", "ssl.jsonl")
    print(json.dumps(combine(alerts, receipts, connections, dns, tls), indent=2))


if __name__ == "__main__":
    main()
