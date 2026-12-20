"""Check CTU-13 Argus candidates against same-directory historical Bro conn.log."""

import collections
import json
import socket
import struct
import sys

from verification.phase1.ctu import reconcile


def reverse(key):
    b, sec, us = key
    return (b[4:8] + b[:4] + b[8:9] + b[11:13] + b[9:11], sec, us)


def compare(rows, lines, *, on_exact=None):
    """Retain one exact timestamp and tuple only. Never emit endpoint data."""
    c = collections.Counter()
    hits = {}
    header = None
    for line in lines:
        if line.startswith("#fields\t"):
            header = line.rstrip("\r\n").split("\t")[1:]
            if len(set(header)) != len(header):
                raise ValueError("duplicate field")
            indexes = [
                header.index(name)
                for name in (
                    "ts",
                    "id.orig_h",
                    "id.orig_p",
                    "id.resp_h",
                    "id.resp_p",
                    "proto",
                    "orig_pkts",
                    "resp_pkts",
                    "missed_bytes",
                )
            ]
            continue
        if line.startswith("#"):
            continue
        fields = line.rstrip("\r\n").split("\t")
        c["bro_rows"] += 1
        if not header or len(fields) != len(header) or c["bro_rows"] > 12000000:
            raise ValueError("invalid log shape")
        ts, a, ap, b, bp, proto, src, dst, miss = [fields[i] for i in indexes]
        if proto not in ("tcp", "udp") or ":" in a + b:
            continue
        sec, us = ts.split(".")
        if len(us) != 6 or not us.isdigit():
            raise ValueError("invalid timestamp")
        key = (
            socket.inet_pton(socket.AF_INET, a)
            + socket.inet_pton(socket.AF_INET, b)
            + struct.pack("!BHH", 6 if proto == "tcp" else 17, int(ap), int(bp)),
            int(sec),
            int(us),
        )
        rev = reverse(key)
        if key not in rows and rev not in rows:
            continue
        canonical = min(key, rev)
        hits[canonical] = None if canonical in hits else (key, src, dst, miss)
    if not c["bro_rows"]:
        raise ValueError("empty log")
    for key, (tag, sp, dp) in rows.items():
        rev = reverse(key)
        canonical = min(key, rev)
        c[tag + "_candidates"] += 1
        if rev in rows or (canonical in hits and hits[canonical] is None):
            result = "ambiguous"
        elif canonical not in hits:
            result = "unmatched"
        else:
            direction, src, dst, miss = hits[canonical]
            if direction != key:
                result = "reverse"
            elif not src.isdigit() or not dst.isdigit() or miss != "0":
                result = "incomplete"
            elif (int(src), int(dst)) != (sp, dp):
                result = "packet_disagree"
            else:
                result = "exact"
                if on_exact is not None:
                    on_exact(canonical, tag)
        c[tag + "_" + result] += 1
    return dict(c)


def audit(i, *, on_exact=None):
    if not 42 <= i <= 54:
        raise ValueError("Outside CTU-13")
    result = {}

    def inspect(rows):
        with open(f"{i}.conn.log", encoding="ascii") as f:
            result.update(compare(rows, f, on_exact=on_exact))

    reconcile(i, inspect_candidates=inspect)
    return result


def audit_all():
    """Compare canonical exact events across all captures without persisting keys."""
    totals = collections.Counter()
    seen = {}

    def record(key, tag):
        if key in seen:
            if seen[key] is not None:
                totals[seen[key] + "_unique"] -= 1
                totals["repeated_keys"] += 1
            seen[key] = None
        else:
            seen[key] = tag
            totals[tag + "_unique"] += 1

    for number in range(42, 55):
        totals.update(audit(number, on_exact=record))
        totals["files"] += 1
    return totals


if __name__ == "__main__":
    try:
        if len(sys.argv) == 1:
            print(json.dumps(audit_all()))
        for arg in sys.argv[1:]:
            print(json.dumps({int(arg): audit(int(arg))}), flush=True)
    except Exception:
        sys.exit("Invalid or unavailable ctu_bro evidence")
