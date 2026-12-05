"""Measure equivalent offline parser CLIs on the same synthetic records (Linux)."""

import argparse
import hashlib
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from verification.zeek_parser.contract import same_output
from verification.zeek_parser.fixtures import SEED, benchmark_rows


def run_cli(command, source, output):
    """Time one CLI, reporting its own CPU and peak RSS (Linux wait4, KiB)."""
    output.seek(0)
    output.truncate()
    source.seek(0)
    begin = time.perf_counter()
    with subprocess.Popen(command, stdin=source, stdout=output, stderr=subprocess.PIPE) as child:
        while True:
            pid, status, usage = os.wait4(child.pid, os.WNOHANG)
            if pid:
                child.returncode = os.waitstatus_to_exitcode(status)
                break
            if time.perf_counter() - begin >= 120:
                child.kill()
                child.wait()
                raise ValueError("parser exceeded the benchmark deadline")
            time.sleep(0.001)
        wall = time.perf_counter() - begin
        if child.returncode or child.stderr.read(1):
            raise ValueError("parser did not complete cleanly")
    output.seek(0)
    digest = hashlib.file_digest(output, "sha256").hexdigest()
    output.seek(0)
    return {"wall_s": wall, "cpu_s": usage.ru_utime + usage.ru_stime, "peak_rss_kib": usage.ru_maxrss}, digest


def parity(reference, candidate, count):
    counts = {"accepted": 0, "rejected": 0}
    for index in range(1, count + 1):
        first, second = reference.readline(), candidate.readline()
        if not first or not second:
            raise ValueError("benchmark output lost a line")
        left, right = json.loads(first), json.loads(second)
        if not same_output(left, right) or type(left.get("line")) is not int or left["line"] != index:
            raise ValueError(f"benchmark outputs differ at line {index}")
        counts[left["outcome"]] += 1
    if reference.readline() or candidate.readline():
        raise ValueError("benchmark output contained extra lines")
    return counts


def run_size(commands, count, pairs):
    metrics = {name: [] for name in commands}
    with (
        tempfile.TemporaryFile() as source,
        tempfile.TemporaryFile() as reference,
        tempfile.TemporaryFile() as candidate,
    ):
        for row in benchmark_rows(count):
            source.write(row)
        source.seek(0)
        fixture_digest = hashlib.file_digest(source, "sha256").hexdigest()
        output = {"python": reference, "rust": candidate}
        baseline = {name: run_cli(cmd, source, output[name])[1] for name, cmd in commands.items()}
        counts = parity(reference, candidate, count)
        for pair in range(pairs):
            for name in ("python", "rust") if pair % 2 == 0 else ("rust", "python"):
                item, digest = run_cli(commands[name], source, output[name])
                if digest != baseline[name]:
                    raise ValueError("benchmark output changed after the parity check")
                metrics[name].append({**item, "rows_per_s": count / item["wall_s"]})
    summary = {
        name: {key: statistics.median(item[key] for item in records) for key in records[0]}
        for name, records in metrics.items()
    }
    return {
        "lines": count,
        "fixture_sha256": fixture_digest,
        "outcomes": counts,
        "runs": metrics,
        "median": summary,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="path to the optimized Rust executable")
    args = parser.parse_args()
    if not sys.platform.startswith("linux") or sys.version_info[:3] != (3, 12, 3):
        parser.error("use Linux and the pinned Python 3.12.3 reference")
    selected_cpu = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {selected_cpu})
    commands = {
        "python": [sys.executable, "-B", "-m", "verification.zeek_parser.reference"],
        "rust": [str(args.binary.resolve(strict=True))],
    }
    distro = platform.freedesktop_os_release().get("PRETTY_NAME", "Linux")
    binary_hash = hashlib.sha256(args.binary.read_bytes()).hexdigest()
    report = {
        "system": distro,
        "architecture": platform.machine(),
        "kernel": platform.release(),
        "python": platform.python_version(),
        "cpus_available_to_each_child": 1,
        "seed": SEED,
        "rust_binary_sha256": binary_hash,
        "warmups_each_size": 1,
        "pairs_each_size": 5,
        "cases": [run_size(commands, size, 5) for size in (10_000, 100_000)],
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
