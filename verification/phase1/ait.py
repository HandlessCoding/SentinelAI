"""Read-only CAM-LDS scenario 3 corroboration. Emit only aggregate counts."""

import hashlib
import json
import re
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from zipfile import ZipFile


def member(z, suffix):
    (name,) = [n for n in z.namelist() if n.endswith(suffix)]
    return z.open(name)


def evidence(path, fingerprints):
    with ZipFile(path) as z:
        if len(z.infolist()) > 100000 or sum(x.file_size for x in z.infolist()) > 8_000_000_000:
            raise ValueError("CAM archive exceeds reviewed bounds")
        steps = [json.loads(line) for line in member(z, "/attackmate.json")]
        actions = [
            s for s in steps if "Initial Access" in (s["parameters"].get("metadata") or {}).get("tactics", "")
        ]
        counts = Counter(runs=1, initial_access_tags=len(actions))
        flows = []
        for name in z.namelist():
            if not name.endswith("/eve.json"):
                continue
            for line in z.open(name):
                try:
                    event = json.loads(line)
                except ValueError:
                    counts["invalid_json"] += 1
                    continue
                if event.get("event_type") == "flow":
                    key = hashlib.sha256(line.strip()).digest()
                    fingerprints.setdefault(key, set()).add(path.name)
                    if len(flows) >= 10000:
                        raise ValueError("Flow limit exceeded")
                    flows.append((event, key))
        counts["flows"] = len(flows)
        candidates = []
        for step in actions:
            if step["type"] != "ssh":
                continue
            params = step["parameters"]
            start = datetime.fromisoformat(step["start-datetime"])
            accepted = []
            for line in member(z, "/reposerver/logs/log/auth.log"):
                match = re.search(rb"Accepted \S+ for (\S+) from (\S+) port (\d+)", line)
                if not match or match[1].decode() != params["username"]:
                    continue
                ts = datetime.strptime(str(start.year) + " " + line[:15].decode(), "%Y %b %d %H:%M:%S")
                if 0 <= (ts - start).total_seconds() <= 3:
                    accepted.append((match[2].decode(), int(match[3]), ts))
            if len(accepted) != 1:
                continue
            counts["unique_accepted"] += 1
            source, source_port, ts = accepted[0]
            rules = [
                entry.split()
                for entry in member(z, "/inetfw/configs/etc/shorewall/rules").read().decode().splitlines()
            ]
            matches = [r for r in rules if len(r) >= 5 and r[0] == "DNAT" and r[4] == str(params["port"])]
            if len(matches) != 1:
                continue
            _, ref, port = matches[0][2].split(":")
            mapping = dict(
                entry.split("=", 1)
                for entry in member(z, "/inetfw/configs/etc/shorewall/params").read().decode().splitlines()
                if "=" in entry
            )
            target = mapping[ref.lstrip("$")]
            linked = []
            for event, key in flows:
                if (
                    event.get("src_ip"),
                    event.get("src_port"),
                    event.get("dest_ip"),
                    event.get("dest_port"),
                ) != (source, source_port, target, int(port)):
                    continue
                if event.get("app_proto") != "ssh" or event.get("proto") != "TCP":
                    continue
                flow = event["flow"]
                observed = datetime.fromisoformat(flow["start"])
                if observed.utcoffset().total_seconds() != 0:
                    continue
                wall = observed.replace(tzinfo=None)
                if (
                    abs((wall - start).total_seconds()) <= 1
                    and -1 <= (ts - wall).total_seconds() <= 3
                    and min(flow["pkts_toserver"], flow["pkts_toclient"]) > 0
                ):
                    linked.append(key)
            if len(linked) == 1:
                counts["unique_flow_link"] += 1
                candidates.extend(linked)
        return counts, candidates


def run(root):
    fingerprints = {}
    counts = Counter()
    candidates = []
    paths = sorted(root.glob("scenario_3_*.zip"))
    if len(paths) != 6:
        raise ValueError("Expected the six scenario 3 archives")
    for path in paths:
        summary, keys = evidence(path, fingerprints)
        counts.update(summary)
        candidates.extend(keys)
    counts["shared_flow_keys"] = sum(len(s) > 1 for s in fingerprints.values())
    counts["shared_candidates"] = sum(len(fingerprints[k]) > 1 for k in candidates)
    counts["distinct_candidates"] = len(set(candidates))
    return counts


if __name__ == "__main__":
    try:
        print(json.dumps(run(Path(sys.argv[1])), indent=2))
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError):
        sys.exit("Invalid or unavailable CAM evidence")
