import collections
import datetime
import json
import sys
from pathlib import Path


def profile(path):
    days = collections.Counter()
    c = collections.Counter()
    with path.open("rb") as f:
        h = f.readline().strip().split(b",")
        if len(h) != 55 or h[0] != b"FLOW_START_MILLISECONDS":
            raise ValueError("Wrong release")
        for line in f:
            a, b, rest = line.split(b",", 2)
            a = int(a)
            b = int(b)
            days[a // 86400000] += 1

            c["negative"] += b < a
            c["over_day"] += b - a > 86400000
            c["cross_day"] += a // 86400000 != b // 86400000
            c["records"] += 1
    c["dates"] = {
        str(datetime.date(1970, 1, 1) + datetime.timedelta(days=i)): n for i, n in sorted(days.items())
    }
    c["source_capture_column"] = any(b"CAPTURE" in x for x in h)
    return c


if __name__ == "__main__":
    print(json.dumps(profile(Path(sys.argv[1]))))
