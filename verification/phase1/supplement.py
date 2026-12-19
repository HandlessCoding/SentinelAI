"""Aggregate-only screens of local UWF and CESNET development flow files."""

import csv
import hashlib
import io
import json
import re
import sys
import tarfile
from collections import Counter, defaultdict
from pathlib import Path

RELEASES = ("Fall24-2", "Sum25-1", "Sum25-2")


def summarize(events):
    result = Counter()
    for rows in events.values():
        if len(rows) > 1:
            result["repeated_keys"] += 1
            result["rows_in_repeated_keys"] += len(rows)
            if len({source for source, _ in rows}) > 1:
                result["cross_capture_keys"] += 1
            if len({label for _, label in rows}) > 1:
                result["conflicting_keys"] += 1
        else:
            result[rows[0][1]] += 1
    return result


def packets(a, b):
    return a.isdecimal() and b.isdecimal() and 0 < int(a) + int(b) <= 4294967295


def uwf(root):
    events = defaultdict(list)
    counts = Counter()
    manifest = json.loads((Path(__file__).with_name("uwf_manifest.json")).read_text())
    if len(manifest) != 19 or len({row[0] for row in manifest}) != 19:
        raise ValueError("Incomplete UWF manifest")
    for name, digest, release, folder, url, size in manifest:
        if (
            release not in RELEASES
            or not re.fullmatch(r"[A-Za-z0-9_-]+\.csv", name)
            or not 0 < size < 20_000_000
        ):
            raise ValueError("Unexpected UWF source")
        if name != release + "-" + folder.rstrip("/") + "-" + url.split("/")[-1] or not url.startswith(
            "https://datasets.uwf.edu/data/UWF-ZeekData" + release + "/csv/" + folder
        ):
            raise ValueError("Unrecognized source mapping")
        path = root / name
        if path.stat().st_size != size or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError("UWF local integrity mismatch")
        with path.open(encoding="utf-8-sig", newline="") as f:
            for r in csv.DictReader(f):
                counts[release] += 1
                key = tuple(
                    r[k]
                    for k in ("ts", "src_ip_zeek", "src_port_zeek", "dest_ip_zeek", "dest_port_zeek", "proto")
                )
                label = "unknown"
                if folder == "Initial_Access/":
                    counts["initial_labels"] += 1
                if packets(r["orig_pkts"], r["resp_pkts"]) and all(key) and key[-1] in ("tcp", "udp", "icmp"):
                    if folder == "Benign/" and r.get("label_binary") == "False":
                        label = "benign"
                    elif r.get("label_binary") == "True" and r.get("label_technique") not in (
                        None,
                        "none",
                        "Duplicate",
                        "",
                    ):
                        label = "initial" if folder == "Initial_Access/" else "other_attack"
                events[key].append((release, label))
    return dict(observed=counts, unique_screen=summarize(events))


def cesnet(root):
    path = root / "botnet.tar.gz"
    if (
        path.stat().st_size != 4218619
        or hashlib.md5(path.read_bytes(), usedforsecurity=False).hexdigest()
        != "4df0c80a20e6d6f74d91f406d7ca4b48"
    ):
        raise ValueError("Unexpected CESNET deposit")
    desc = json.loads((root / "cesnet.json").read_text())["metadata"]["description"]
    targets = {
        m[0]: m[1:]
        for m in re.findall(
            r"<td>([0-9]+-u[0-9_]+)</td>\s*<td>([A-Za-z0-9]+)</td>\s*<td>([0-9.*]+)</td>\s*<td>([0-9*]+)</td>",
            desc,
        )
    }
    c = Counter()
    events = defaultdict(list)
    seen = set()
    with tarfile.open(path, "r:gz") as archive:
        for m in archive:
            if not m.name.endswith("/train.csv"):
                continue
            site = m.name.split("/")[-2]
            if not re.fullmatch("Gafgyt|Mirai|Kaiji|Hailbot|Miori|Xorbot", targets[site][0]):
                raise ValueError("Unknown sample")
            if site in seen or not m.isfile() or m.size > 50_000_000:
                raise ValueError("Unexpected training member")
            seen.add(site)
            family, host, port = targets[site]
            with io.TextIOWrapper(archive.extractfile(m)) as stream:
                rows = csv.reader(stream)
                h = next(rows)
                if h[7:9] != ["uint32 PACKETS", "uint32 PACKETS_REV"]:
                    raise ValueError("Unexpected schema")
                for row in rows:
                    c["rows"] += 1
                    if len(row) != len(h):
                        raise ValueError("Invalid row")
                    label = "unknown"
                    if (
                        "*" not in host + port
                        and (host, port) in ((row[0], row[1]), (row[2], row[3]))
                        and packets(*row[7:9])
                    ):
                        label = family
                    events[tuple(row[:6])].append((site, label))
    if len(seen) != 32:
        raise ValueError("Capture count mismatch")
    return dict(observed=c, unique_screen=summarize(events))


if __name__ == "__main__":
    root = Path(sys.argv[1])
    try:
        print(json.dumps(dict(uwf=uwf(root), cesnet=cesnet(root)), indent=2))
    except (ValueError, OSError, KeyError, IndexError, csv.Error, tarfile.TarError):
        sys.exit("Invalid development source")
