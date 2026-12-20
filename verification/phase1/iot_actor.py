"""Check attribution against publisher actors. Timing alone is insufficient."""

import csv
import hashlib
import io
import json
import sys
import zipfile
from collections import Counter, defaultdict
from datetime import datetime
from ipaddress import ip_address
from pathlib import Path

from verification.phase1.iot_screen import EXPECTED, LABELS, SCHEMA


def timeline(text):
    note, body = text.split("\n", 1)
    if not note.startswith("# when the destination = null"):
        raise ValueError("Wrong timeline")
    events = json.loads(body)
    if len(events) != 302:
        raise ValueError("Incomplete timeline")
    index = defaultdict(list)
    for i, event in enumerate(events):
        start, end = (datetime.fromisoformat(event[k]) for k in ("start_time_utc", "end_time_utc"))
        if not start.tzinfo or not end.tzinfo or start > end or event["attack_type"] not in LABELS:
            raise ValueError("Invalid event")
        targets = event["destinations"]
        if targets is not None:
            targets = frozenset(str(ip_address(a)) for a in targets)
        key = (str(ip_address(event["source"])), event["attack_type"])
        index[key].append((start.timestamp(), end.timestamp(), targets, i))
    return index


def classify(row, index):
    src, dst = row[2], row[4]
    if src == dst or row[-1] != "originator" or row[-3] != "window":
        return "other_role_or_label_source"
    ts = float(row[0])
    matches = [
        (targets, i)
        for start, end, targets, i in index.get((src, row[-7]), ())
        if start <= ts <= end and (targets is None or dst in targets)
    ]
    if len(matches) != 1:
        return "no_unique_source_window"
    targets, i = matches[0]
    if row[-2] == str(i):
        numbering = "zero"
    elif row[-2] == str(i + 1):
        numbering = "one"
    else:
        numbering = "other"
    return ("explicit_" if targets is not None else "broad_") + numbering


def screen(root):
    index = timeline((root / "all_attacks_logs.json").read_text(encoding="utf8"))
    counts = Counter()
    with zipfile.ZipFile(root / "iot_dataset_v7.zip") as z, z.open("iot_dataset_v7.csv") as f:
        rows = csv.reader(io.TextIOWrapper(f, encoding="utf8", newline=""))
        if hashlib.sha256(",".join(next(rows)).encode()).hexdigest() != SCHEMA:
            raise ValueError("Wrong columns")
        for r in rows:
            counts["processed"] += 1
            if len(r) != 87 or counts["processed"] > EXPECTED:
                raise ValueError("Wrong shape")
            if r[-6] == "conn" and r[-8] == "1":
                counts["attack_connections"] += 1
                counts[classify(r, index)] += 1
    if counts["processed"] != EXPECTED:
        raise ValueError("Incomplete table")
    return counts


if __name__ == "__main__":
    try:
        print(json.dumps(screen(Path(sys.argv[1]))))
    except Exception:
        sys.exit("Invalid or unavailable attribution evidence")
