"""Offline Unraveled NFStream screen. Keep all sensors in one network."""

import csv
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

SCHEMA = "9c741583cb61eeb882d743d55443584620d100c80c570ea7810bebb7fe8a5f2b"


def check_object(path, size, etag, sha):
    """Compare local copy with S3 object metadata and acquisition hash."""
    if path.stat().st_size != size or not 0 < size <= 200_000_000:
        raise ValueError("Unexpected object length")
    digest = hashlib.sha256()
    parts = []
    with path.open("rb") as source:
        while chunk := source.read(16 << 20):
            digest.update(chunk)
            parts.append(hashlib.md5(chunk, usedforsecurity=False).digest())
    actual = parts[0].hex()
    if "-" in etag:
        actual = hashlib.md5(b"".join(parts), usedforsecurity=False).hexdigest() + f"-{len(parts)}"
    if actual != etag or digest.hexdigest() != sha:
        raise ValueError("Object mismatch")


def observe(row, seen, counts, gateway):
    if len(row) != 89:
        counts["malformed"] += 1
        return
    endpoints = sorted(((row[2], row[5]), (row[6], row[9])))
    key = hashlib.sha256(repr((endpoints, row[10], int(row[14]))).encode()).digest()
    stage = row[-3]
    counts["rows"] += 1
    counts["gateway" if gateway else "subnet"] += 1
    if stage == "Establish Foothold":
        counts["foothold"] += 1
        if row[-4] == "Encrypted Channel: Symmetric Cryptography":
            counts["encrypted_channel"] += 1
        elif row[-4] == "Hijack Execution Flow: Path Interception by PATH Environment Variable":
            counts["path_interception"] += 1
    elif stage == "Benign":
        counts["benign"] += 1
    elif stage == "Lateral Movement":
        counts["lateral"] += 1
    elif stage == "Reconnaissance":
        counts["recon"] += 1
    else:
        counts["other"] += 1
    if key in seen:
        counts["repeat_excess"] += 1
        if seen[key] is not None:
            counts["repeated_groups"] += 1
        seen[key] = None
    else:
        seen[key] = stage == "Establish Foothold"


def host_screen(root):
    """Count explicit foothold labels only on intact five-field host records."""
    counts = Counter()
    for family in ("audit", "auth"):
        files = json.loads((root / (family + ".json")).read_text())
        if len(files) != 8 or len({f["id"] for f in files}) != 8:
            raise ValueError("Wrong host file set")
        for i, entry in enumerate(files):
            path = root / f"{family}-{i}.dat"
            if path.stat().st_size > 100_000_000:
                raise ValueError("Oversized host log")
            blob = path.read_bytes()
            if (
                hashlib.sha1(b"blob %d\0" % len(blob) + blob, usedforsecurity=False).hexdigest()
                != entry["id"]
            ):
                raise ValueError("Git blob mismatch")
            with path.open(encoding="utf8", newline="") as f:
                records = csv.reader(f)
                if next(records) != ["LogEvent", "Activity", "Stage", "DefenderResponse", "Signature"]:
                    raise ValueError("Unexpected header")
                for record in records:
                    if len(record) != 5:
                        counts[family + "_excluded"] += 1
                    else:
                        counts[family + "_screened"] += 1
                        counts[family + "_foothold"] += int(record[2] == "Establish Foothold")
    return counts


def screen(root):
    seen = {}
    counts = Counter()
    names = set()
    objects = set()
    hashes = []
    for manifest, gateway, n in (("dapt_manifest.json", True, 26), ("subnet_manifest.json", False, 147)):
        records = json.loads((root / manifest).read_text())
        if len(records) != n:
            raise ValueError("Incomplete sensor set")
        for name, obj, size, etag, sha in records:
            prefix = "netgw" if gateway else "net10"
            if not Path(obj).name.startswith(prefix) or obj in objects or name in names:
                raise ValueError("Duplicate or unexpected object")
            if name not in {f"dapt-{i:03}.csv" for i in range(175)}:
                raise ValueError("Unexpected local file")
            objects.add(obj)
            names.add(name)
            path = root / name
            check_object(path, size, etag, sha)
            hashes.append(sha)
            with path.open(encoding="utf8", newline="") as f:
                rows = csv.reader(f, quoting=csv.QUOTE_NONE)
                if hashlib.sha256(",".join(next(rows)).encode()).hexdigest() != SCHEMA:
                    raise ValueError("Wrong schema")
                for row in rows:
                    observe(row, seen, counts, gateway)
    if (
        hashlib.sha256("".join(sorted(hashes)).encode()).hexdigest()
        != "018e40eda20d7469919ddaa78b46ee9f68b426fd5af64b582432da1f92fb6fcc"
    ):
        raise ValueError("Unexpected flow snapshot")
    counts["singleton_foothold"] = sum(x is True for x in seen.values())
    return counts


if __name__ == "__main__":
    try:
        audit = host_screen if sys.argv[2:] == ["--hosts"] else screen
        print(json.dumps(audit(Path(sys.argv[1])), indent=2))
    except Exception:
        sys.exit("Invalid or unavailable unraveled evidence")
