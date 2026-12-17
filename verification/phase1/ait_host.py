"""Compare AIT-LDS host POST labels with AIT Netflow candidates using cached ZIP ranges."""

import csv
import io
import json
import re
import sys
from datetime import datetime, timedelta
from pathlib import Path
from zipfile import BadZipFile, ZipFile


class CachedZip(io.RawIOBase):
    """Read only from pre-fetched slices of a single publisher ZIP."""

    def __init__(self, root, site, size):
        self.size = size
        self.offset = 0
        self.ranges = []
        for path in root.glob(site + "*.part"):
            match = re.fullmatch(site + r"(\d+)-(\d+)\.part", path.name)
            if match:
                start, end = map(int, match.groups())
                if 0 <= start < end <= size and end - start == path.stat().st_size:
                    self.ranges.append((start, end, path))

    def seekable(self):
        return True

    def tell(self):
        return self.offset

    def seek(self, n, whence=0):
        self.offset = (0, self.offset, self.size)[whence] + n
        if self.offset < 0:
            raise OSError("Negative seek")
        return self.offset

    def read(self, n=-1):
        end = self.size if n < 0 else min(self.offset + n, self.size)
        if end <= self.offset:
            return b""
        for start, stop, path in self.ranges:
            if start <= self.offset and end <= stop and end - self.offset <= 40_000_000:
                with path.open("rb") as f:
                    f.seek(self.offset - start)
                    data = f.read(end - self.offset)
                self.offset = end
                return data
        raise OSError("Missing cached range")


def uploads(archive):
    for info in archive.infolist():
        if (
            not info.filename.startswith("labels/intranet_server/logs/apache2/")
            or "access.log" not in info.filename
            or not info.compress_size
        ):
            continue
        log = archive.getinfo("gather/" + info.filename[7:])
        if max(info.file_size, log.file_size) > 100_000_000:
            raise ValueError("Host evidence exceeds limit")
        rows = archive.read(log).splitlines()
        for line in archive.read(info).splitlines():
            label = json.loads(line)
            if "webshell_upload" not in label["labels"]:
                continue
            if not 1 <= label["line"] <= len(rows):
                raise ValueError("Invalid host reference")
            row = rows[label["line"] - 1]
            match = re.search(rb'\[([^\]]+)\] "POST ', row)
            if match:
                clock = datetime.strptime(match[1].decode(), "%d/%b/%Y:%H:%M:%S %z")
                yield clock.replace(tzinfo=None), row.split()[0].decode()


def review(cache, flows):
    metadata = json.loads((cache / "5789064.json").read_text())
    for item in metadata["files"]:
        site = item["key"].removesuffix(".zip")
        if not re.fullmatch("[a-z]+", site):
            raise ValueError("Unexpected testbed")
        with ZipFile(CachedZip(cache, site, item["size"])) as archive:
            ((post, source),) = uploads(archive)
        counts = [0, 0, 0, 0]
        files = sorted(flows.glob(site + "_netflows_tcp*.csv"))
        if len(files) != 2:
            raise ValueError("Expected complete and incomplete TCP")
        for path in files:
            with path.open("rb") as f:
                header = next(f).decode().strip().split(",")
                for line in f:
                    if not line.rstrip().endswith(b",upload_rce_shell"):
                        continue
                    row = next(csv.reader([line.decode()]))
                    start = datetime.fromisoformat(row[header.index("timestamp")])
                    counts[0] += 1
                    if abs((start - post).total_seconds()) > 2:
                        continue
                    counts[1] += 1
                    if row[0] != source:
                        continue
                    counts[2] += 1
                    end = start + timedelta(milliseconds=float(row[header.index("durat:31")]))
                    counts[3] += start < post + timedelta(seconds=1) and end >= post
        print(site, *counts, flush=True)


if __name__ == "__main__":
    try:
        review(Path(sys.argv[1]), Path(sys.argv[2]))
    except (OSError, BadZipFile, ValueError, KeyError, IndexError):
        sys.exit("Incomplete or invalid AIT evidence")
