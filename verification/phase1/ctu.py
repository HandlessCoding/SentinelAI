"""CTU-13 Argus 3 flow-only reconciliation, aggregate output only."""

import calendar
import collections
import csv
import datetime
import json
import re
import socket
import struct
import sys


def records(f):
    while h := f.read(4):
        t, _, n = struct.unpack("!BBH", h)
        if not n:
            raise ValueError("empty record")
        data = f.read(4 * n - 4)
        if len(data) != 4 * n - 4:
            raise ValueError("truncated record")
        if t >> 4 == 1:
            yield data


def parts(data):
    while data:
        t, s, q, n = data[:4]
        n = 1 if t & 128 else (q * 256 + n if s & 128 else n)
        if not n or len(data) < n * 4:
            raise ValueError("invalid DSR length")
        yield t, s, q, data[4 : n * 4]
        data = data[n * 4 :]


def meter(s, q, b):
    if s not in (1, 4) or q not in range(1, 13):
        raise ValueError("meter encoding")
    width = "BHIQ"[(q - 1) % 4]
    stride = 2 if s == 1 else 3
    fmt = "!" + width * (stride if q > 4 else 2 * stride)
    if len(b) != ((struct.calcsize(fmt) + 3) // 4) * 4:
        raise ValueError("meter width")
    values = struct.unpack_from(fmt, b)
    if q <= 4:
        return values[:2] + values[stride : stride + 2]
    if q <= 8:
        return values[:2] + (0, 0)
    return (0, 0) + values[:2]


def classify(label):
    if re.fullmatch(r"flow=From-Botnet-.+", label):
        return "botnet"
    if re.fullmatch(r"flow=(?:From-|To-)?Normal-.+", label):
        return "normal"
    return "unknown"


def reconcile(i, *, inspect_candidates=None):
    if not 42 <= i <= 54:
        raise ValueError("Outside CTU-13")
    c = collections.Counter()
    lookup = {}
    seen = set()
    with open(f"{i}.argus", "rb") as f:
        for data in records(f):
            c["binary"] += 1
            if c["binary"] > 5_000_000:
                raise ValueError("Binary count limit")
            fields = list(parts(data))
            d = {t: (s, q, b) for t, s, q, b in fields}
            if len(d) != len(fields):
                c["ambiguous_fields"] += 1
                continue
            if not {2, 3, 16, 102} <= d.keys():
                continue
            s, q, b = d[2]
            if (q & 31) != 1 or len(b) != 16 or b[8] not in (6, 17):
                continue
            ts, tq, tb = d[3]
            if tq != 24 or (ts & 7) not in (1, 5):
                continue
            sec, us = struct.unpack_from("!II", tb)
            key = (b[:9] + b[10:14], sec, us)
            if key in lookup:
                lookup[key] = None
                c["binary_key_collision"] += 1
                continue
            lookup[key] = (meter(*d[16]), d[102][2].rstrip(b"\0"))
        c["binary_keys"] = len(lookup)
    counts = {}
    dates = {}
    with open(f"../ctu{i}.binetflow", newline="") as f:
        r = csv.reader(f)
        next(r)
        for x in r:
            c["csv"] += 1
            if len(x) != 15 or c["csv"] > 5_000_000:
                raise ValueError("CSV shape limit")
            tag = classify(x[14])
            c[tag] += 1
            if x[2] not in ("tcp", "udp"):
                continue
            c[tag + "_tcp_udp"] += 1
            if x[0][:19] not in dates:
                dates[x[0][:19]] = (
                    calendar.timegm(datetime.datetime.strptime(x[0][:19], "%Y/%m/%d %H:%M:%S").timetuple())
                    - 7200
                )
            if not (x[4].isdigit() and x[7].isdigit()):
                c["missing_ports"] += 1
                continue
            if ":" in x[3] + x[6]:
                c["ipv6"] += 1
                continue
            k = (
                socket.inet_aton(x[3])
                + socket.inet_aton(x[6])
                + struct.pack("!BHH", 6 if x[2] == "tcp" else 17, int(x[4]), int(x[7])),
                dates[x[0][:19]],
                int(x[0][20:]),
            )
            if k in seen:
                counts.pop(k, None)
                c["csv_key_collision"] += 1
                continue
            seen.add(k)
            if not lookup.get(k):
                c["unlinked"] += 1
                continue
            (sp, sb, dp, db), label = lookup.pop(k)
            if label != x[14].encode():
                c["label_disagree"] += 1
                continue
            if (sp + dp, sb + db, sb) != tuple(map(int, x[11:14])):
                c["meter_disagree"] += 1
                continue
            if tag != "unknown" and 0 < sp + dp <= 4294967295:
                counts[k] = (tag, sp, dp)
            c["matched"] += 1
    for tag, sp, dp in counts.values():
        c[tag + "_candidate"] += 1
        c[tag + "_src_packets"] += sp
        c[tag + "_dst_packets"] += dp

    if inspect_candidates is not None:
        inspect_candidates(counts)
    return dict(c)


if __name__ == "__main__":
    try:
        for i in sys.argv[1:]:
            print(int(i), json.dumps(reconcile(int(i))), flush=True)
    except (OSError, ValueError, IndexError, struct.error, csv.Error):
        sys.exit("Invalid or unavailable CTU evidence")
