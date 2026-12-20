"""Screen AIT intranet sensor evidence around each labeled host upload."""

import json
import re
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from zipfile import ZipFile

from verification.phase1.ait_host import CachedZip, uploads


def inspect_events(lines, post, source):
    counts = Counter()
    links = set()
    for line in lines:
        try:
            event = json.loads(line)
        except ValueError:
            counts["invalid"] += 1
            continue
        if event.get("src_ip") != source or event.get("proto") != "TCP":
            continue
        # Same local wall-clock assumption as ait_host. This is not clock proof.
        clock = datetime.fromisoformat(event["timestamp"]).replace(tzinfo=None)
        if abs((clock - post).total_seconds()) > 3:
            continue
        if event["event_type"] == "tls":
            counts["tls"] += 1
            links.add((event["src_port"], event["dest_ip"], event["dest_port"]))
        elif event["event_type"] == "http" and event.get("http", {}).get("http_method") == "POST":
            counts["visible_posts"] += 1
    counts["tls_links"] = len(links)
    counts["sites_multiple_tls"] = int(len(links) > 1)
    return counts


def screen(cache):
    files = json.loads((cache / "5789064.json").read_text())["files"]
    if len({x["key"] for x in files}) != 8 or len(files) != 8:
        raise ValueError("Invalid site list")
    counts = Counter()
    for item in files:
        site = item["key"].removesuffix(".zip")
        if not re.fullmatch("[a-z]+", site):
            raise ValueError("Invalid testbed")
        with ZipFile(CachedZip(cache, site, item["size"])) as z:
            ((post, source),) = uploads(z)
            member = z.getinfo("gather/intranet_server/logs/suricata/eve.json")
            if member.file_size > 500_000_000:
                raise ValueError("Oversized member")
            with z.open(member) as f:
                counts.update(inspect_events(f, post, source))
            counts["sites"] += 1
    return counts


if __name__ == "__main__":
    try:
        print(json.dumps(screen(Path(sys.argv[1]))))
    except Exception:
        sys.exit("Invalid or incomplete sensor evidence")
