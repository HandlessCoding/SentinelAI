"""Check only the seven previously screened AWS days against the publisher index."""

import hashlib
import json
import re
import sys
from pathlib import Path

DAYS = ("14", "15", "16", "20", "21", "22", "23")
BASE = "https://cse-cic-ids2018.s3.amazonaws.com/"


def etag(path):
    parts = []
    with path.open("rb") as f:
        while part := f.read(16 * 1024 * 1024):
            parts.append(hashlib.md5(part, usedforsecurity=False).digest())
    return hashlib.md5(b"".join(parts), usedforsecurity=False).hexdigest() + "-" + str(len(parts))


def check(csv_dir, raw_dir):
    objects = json.loads(Path(__file__).with_name("aws_identity.json").read_text())
    for day in DAYS:
        keys = [k for k in objects if day + "-02-2018" in k]
        (csv_key,) = [k for k in keys if k.endswith(".csv")]
        (raw_key,) = [k for k in keys if k.endswith(("pcap.zip", "pcap.rar"))]
        if not re.fullmatch(
            r"Original Network Traffic and Log data/[A-Za-z]+-\d{2}-02-2018/pcap\.(rar|zip)", raw_key
        ) or not re.fullmatch(
            r"Processed Traffic Data for ML Algorithms/[A-Za-z]+-\d{2}-02-2018_TrafficForML_CICFlowMeter.csv",
            csv_key,
        ):
            raise ValueError("Unexpected key")
        csv = csv_dir / (Path(csv_key).name.split("_")[0] + ".csv")
        raw = raw_dir.joinpath(*raw_key.split("/")[-2:])
        size, tag = objects[raw_key]["size"], objects[raw_key]["etag"]
        with raw.open("rb") as f:
            f.seek(-65536, 2)
            tail = f.read()
        tail_digest = hashlib.sha256(tail).hexdigest()
        with csv.open("rb") as f:
            h = f.readline(8192).lower()
        print(
            json.dumps(
                dict(
                    day=day,
                    csv_match=(csv.stat().st_size, etag(csv))
                    == (objects[csv_key]["size"], objects[csv_key]["etag"]),
                    raw_size=size == raw.stat().st_size,
                    raw_tail=tail_digest == objects[raw_key]["tail_sha256"],
                    raw_tag=tag,
                    endpoint_columns=b"src ip" in h and b"dst ip" in h,
                )
            ),
            flush=True,
        )


if __name__ == "__main__":
    check(*(Path(x) for x in sys.argv[1:]))
