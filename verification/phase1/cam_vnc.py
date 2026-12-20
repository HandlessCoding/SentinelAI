"""Corroborate CAM-LDS scenario 3 VNC behavior, without changing publisher labels."""

import hashlib
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from zipfile import ZipFile


def utc(value):
    """Treat naive scenario clocks as UTC. This remains a review assumption."""
    t = datetime.fromisoformat(value)
    return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).timestamp()


def executions(lines):
    """Associate audit evidence by complete timestamp and event serial."""
    success = set()
    records = {}
    for line in lines:
        hit = re.match(rb"type=(SYSCALL|EXECVE) msg=audit\(([\d.]+:\d+)\)", line)
        if not hit:
            continue
        kind, event = hit.groups()
        if kind == b"SYSCALL":
            if {b"arch=c000003e", b"syscall=59", b"success=yes"} <= set(line.split()):
                success.add(event)
            continue
        args = re.findall(rb' a(\d+)=(?:"([^"]*)"|([0-9A-F]+))', line)
        count = re.search(rb" argc=(\d+) ", line)
        if count and args and len(args) == int(count[1]) and all(int(a[0]) == j for j, a in enumerate(args)):
            records[event] = b" ".join(value or bytes.fromhex(raw.decode()) for _, value, raw in args)
    return [(float(event.split(b":")[0]), records[event]) for event in success & records.keys()]


def matches(steps, observed, start, end):
    """Count distinct unambiguous submitted inputs seen during this session."""
    linked = set()
    for text, key in zip(steps, steps[1:], strict=False):
        payload = text["parameters"].get("input")
        submitted = utc(key["start-datetime"])
        typed = utc(text["start-datetime"])
        if not payload or not start <= typed <= submitted <= end:
            continue
        if key["cmd"] != "key" or key["parameters"]["key"].lower() not in {"return", "enter"}:
            continue
        hits = [
            (ts, value)
            for ts, value in observed
            if start <= ts <= end and abs(ts - submitted) <= 1 and payload.encode() == value
        ]
        if len(hits) == 1:
            linked.add(hits[0])
    return len(linked)


def inspect_run(z, flows):
    def lines(suffix):
        (name,) = [n for n in z.namelist() if n.endswith(suffix)]
        return z.open(name)

    steps = [json.loads(line) for line in lines("/attackmate.json")]
    vnc = [s for s in steps if s["type"] == "vnc"]
    (connected,) = [
        utc(line[:19].decode())
        for line in lines("/attackmate.log")
        if re.search(rb"\bconnected\b", line.lower()) and b"vnc" in line.lower()
    ]
    (step,) = [
        s
        for s in vnc
        if s["parameters"].get("creates_session") and abs(utc(s["start-datetime"]) - connected) <= 1
    ]
    port = step["parameters"]["port"]
    rules = [line.decode().split() for line in lines("/inetfw/configs/etc/shorewall/rules")]
    (translated,) = [r[2] for r in rules if len(r) >= 5 and r[0] == "DNAT" and r[4] == str(port)]
    _, ref, internal = (translated + ":" + str(port)).split(":")[:3]
    params = dict(
        line.decode().strip().split("=", 1)
        for line in lines("/inetfw/configs/etc/shorewall/params")
        if b"=" in line
    )
    target = params[ref.lstrip("$")]
    candidates = []
    for digest, event in flows:
        if (event["dest_ip"], event["dest_port"]) != (target, int(internal)):
            continue
        flow = event["flow"]
        start, end = utc(flow["start"]), utc(flow["end"])
        if (
            abs(start - connected) <= 2
            and end >= connected
            and min(flow["pkts_toserver"], flow["pkts_toclient"]) > 0
        ):
            candidates.append((digest, start, end))
    ((digest, start, end),) = candidates
    observed = executions(lines("/reposerver/logs/log/audit/audit.log"))
    session = step["parameters"]["creates_session"]
    inputs = [s for s in vnc if s["parameters"]["session"] == session]
    return digest, matches(inputs, observed, start, end)


def run(root):
    archives = sorted(root.glob("scenario_3_*.zip"))
    if len(archives) != 6:
        raise ValueError("Expected all six scenario 3 archives")
    counts = Counter()
    sources = defaultdict(set)
    links = []
    for path in archives:
        flows = []
        with ZipFile(path) as z:
            if len(z.infolist()) > 100000 or sum(x.file_size for x in z.infolist()) > 8_000_000_000:
                raise ValueError("CAM archive exceeds reviewed bounds")
            for name in z.namelist():
                if not name.endswith("/eve.json"):
                    continue
                for line in z.open(name):
                    try:
                        event = json.loads(line)
                    except ValueError:
                        counts["invalid_lines"] += 1
                        continue
                    if event.get("event_type") != "flow":
                        continue
                    digest = hashlib.sha256(line.strip()).digest()
                    sources[digest].add(path.name)
                    if event.get("app_proto") == "rfb" and event.get("proto") == "TCP":
                        flows.append((digest, event))
            if "_vnc_" in path.name:
                counts["rfb_flows"] += len(flows)
                digest, n = inspect_run(z, flows)
                links.append(digest)
                counts["executions"] += n
    counts["distinct_links"] = len(set(links))
    counts["shared_links"] = sum(len(sources[k]) > 1 for k in links)
    return counts


if __name__ == "__main__":
    try:
        import sys

        print(json.dumps(run(Path(sys.argv[1])), indent=2))
    except Exception:
        sys.exit("Invalid or unavailable cam_vnc evidence")
