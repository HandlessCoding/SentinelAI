"""Check the public AWS object inventory. Never open the reserved campaign."""

import json
import re
from pathlib import Path

DAYS = ("14", "15", "16", "20", "21", "22", "23")


def inventory():
    objects = json.loads(Path(__file__).with_name("aws_identity.json").read_text())
    if len(objects) != 2 * len(DAYS):
        raise ValueError("Unexpected object count")
    for day in DAYS:
        keys = [k for k in objects if day + "-02-2018" in k]
        (csv_key,) = [k for k in keys if k.endswith(".csv")]
        (raw_key,) = [k for k in keys if k.endswith(("pcap.zip", "pcap.rar"))]
        for k in (csv_key, raw_key):
            size = objects[k]["size"]
            if (
                type(size) is not int
                or size <= 65536
                or not re.fullmatch(r"[0-9a-f]{32}-[1-9][0-9]*", objects[k]["etag"])
            ):
                raise ValueError("Incomplete publisher inventory")
        if not re.fullmatch("[0-9a-f]{64}", objects[raw_key]["tail_sha256"]):
            raise ValueError("Invalid partial archive digest")
    return {"day_pairs": len(DAYS), "role": "reserved", "row_linkage": False}


if __name__ == "__main__":
    print(json.dumps(inventory()))
