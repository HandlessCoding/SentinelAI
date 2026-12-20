"""Reconcile IoT-SFC CSV connections to their source Zeek records, offline."""

import csv
import hashlib
import io
import json
import sys
import zipfile
from collections import Counter
from pathlib import Path

from verification.phase1.iot_screen import EXPECTED, SCHEMA

FIELDS = "ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service duration orig_bytes resp_bytes conn_state local_orig local_resp missed_bytes history orig_pkts orig_ip_bytes resp_pkts resp_ip_bytes".split()


def fingerprint(sensor, folder, row):
    return hashlib.sha256(repr((sensor, folder, row[1])).encode()).digest()


def signature(row, outbound, inbound):
    return hashlib.sha256(repr((float(row[0]), row[2:7], int(outbound), int(inbound))).encode()).digest()


def index_logs(archive):
    members = [x for x in archive.infolist() if x.filename.endswith("/conn.log")]
    if len(members) != 133 or sum(x.file_size for x in members) != 1793472032:
        raise ValueError("Unexpected Zeek release")
    lookup = {}
    counts = Counter()
    for member in members:
        _, sensor, folder, _ = member.filename.split("/")
        header = False
        with archive.open(member) as stream:
            for line in io.TextIOWrapper(stream, encoding="utf8"):
                if line.startswith("#fields"):
                    header = line.rstrip().split("\t")[1:21] == FIELDS
                    if not header:
                        raise ValueError("Unexpected Zeek schema")
                if line.startswith("#"):
                    continue
                row = line.rstrip("\r\n").split("\t")
                if not header or len(row) < 20:
                    raise ValueError("Invalid Zeek record")
                counts["raw"] += 1
                key = fingerprint(sensor, folder, row)
                if key in lookup or row[14] != "0" or not row[16].isdigit() or not row[18].isdigit():
                    lookup[key] = None
                    counts["raw_repeat_or_incomplete"] += 1
                else:
                    lookup[key] = signature(row, row[16], row[18])
    return lookup, counts


def reconcile(rows, lookup, counts):
    for row in rows:
        counts["processed"] += 1
        if len(row) != 87 or counts["processed"] > EXPECTED:
            raise ValueError("Unexpected CSV shape")
        if row[-6] != "conn":
            continue
        counts["connections"] += 1
        key = fingerprint(row[-5], row[-4], row)
        if key not in lookup:
            counts["absent"] += 1
        elif lookup[key] is None:
            counts["raw_ambiguous_or_incomplete"] += 1
        elif lookup[key] in (True, False):
            if lookup[key] is True:
                counts["singleton_matches"] -= 1
                counts["displaced_matches"] += 1
            counts["csv_repeat_excess"] += 1
            lookup[key] = False
        else:
            ok = row[11].isdigit() and row[12].isdigit() and lookup[key] == signature(row, row[11], row[12])
            counts["singleton_matches" if ok else "disagree_or_incomplete"] += 1
            lookup[key] = ok
    outcomes = (
        "absent",
        "raw_ambiguous_or_incomplete",
        "csv_repeat_excess",
        "displaced_matches",
        "singleton_matches",
        "disagree_or_incomplete",
    )
    if sum(counts[k] for k in outcomes) != counts["connections"]:
        raise ValueError("Incomplete connection accounting")
    return counts


def screen(raw, processed):
    with zipfile.ZipFile(raw) as archive:
        lookup, counts = index_logs(archive)
    with zipfile.ZipFile(processed) as archive, archive.open("iot_dataset_v7.csv") as stream:
        rows = csv.reader(io.TextIOWrapper(stream, encoding="utf8", newline=""))
        if hashlib.sha256(",".join(next(rows)).encode()).hexdigest() != SCHEMA:
            raise ValueError("Unexpected CSV schema")
        reconcile(rows, lookup, counts)
        if counts["processed"] != EXPECTED:
            raise ValueError("Incomplete release")
    return counts


if __name__ == "__main__":
    try:
        print(json.dumps(screen(Path(sys.argv[1]), Path(sys.argv[2])), indent=2))
    except Exception:
        sys.exit("Invalid or unavailable iot_pairs evidence")
