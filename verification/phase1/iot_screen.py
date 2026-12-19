"""Read-only IoT-SFC timing and duplicate audit. Only aggregate counts leave memory."""

import bisect
import collections
import csv
import datetime
import hashlib
import io
import json
import math
import re
import sys
import zipfile
from pathlib import Path


def screen(root):
    text = (root / "all_attacks_logs.json").read_text()
    pairs = re.findall(r'"start_time_utc"\s*:\s*"([^"]+)"\s*,\s*"end_time_utc"\s*:\s*"([^"]+)"', text)
    if len(pairs) != text.count('"attack_type"') or not pairs:
        raise ValueError("Incomplete timeline")
    spans = sorted(tuple(datetime.datetime.fromisoformat(t).timestamp() for t in pair) for pair in pairs)
    ends = []
    starts = []
    for start, end in spans:
        if end < start:
            raise ValueError("Invalid interval")
        starts.append(start)
        ends.append(max(ends[-1] if ends else end, end))
    c = collections.Counter()
    seen = {}
    families = collections.Counter()
    with zipfile.ZipFile(root / "iot_dataset_v7.zip") as z:
        if z.getinfo("iot_dataset_v7.csv").file_size > 14_000_000_000:
            raise ValueError("Archive exceeds release size")
        rows = csv.reader(io.TextIOWrapper(z.open("iot_dataset_v7.csv"), encoding="utf8", newline=""))
        h = next(rows)
        if h[11:13] != ["orig_pkts", "resp_pkts"] or h[-6] != "log_type":
            raise ValueError("Unexpected schema")
        for r in rows:
            c["rows"] += 1
            if c["rows"] > 42020554:
                raise ValueError("Unexpected release")
            if len(r) != len(h):
                raise ValueError("Wrong field count")
            if r[-6] != "conn":
                continue
            c["connections"] += 1
            key = hashlib.blake2b(repr(r[:1] + r[2:7]).encode(), digest_size=16).digest()
            if key in seen:
                old = seen[key]
                if old:
                    families[old] -= 1
                seen[key] = None
                c["excess"] += 1
                continue
            seen[key] = None
            if r[6] not in ("tcp", "udp", "icmp") or not all(r[2:7]):
                continue
            if not (r[11].isdigit() and r[12].isdigit() and 0 < int(r[11]) + int(r[12]) <= 4294967295):
                continue
            try:
                start = float(r[0])
                duration = float(r[8])
            except ValueError:
                continue
            if not math.isfinite(start + duration) or duration < 0:
                continue
            j = bisect.bisect_right(starts, start + duration) - 1
            if r[-8] == "0" and r[-7] == "normal" and r[-3] == "background" and (j < 0 or ends[j] < start):
                label = "outside_window_background"
            elif r[-8] == "1" and j >= 0 and ends[j] >= start:
                label = r[-7]
            else:
                continue
            seen[key] = label
            families[label] += 1
    if c["rows"] != 42020554:
        raise ValueError("Incomplete release")
    return dict(counts=c, window_count=len(pairs), provisional=families)


if __name__ == "__main__":
    print(json.dumps(screen(Path(sys.argv[1]))), flush=True)
