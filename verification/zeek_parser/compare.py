"""Verify the real v1 executable against independent outcomes and the Python reference."""

import argparse
import json
import os
import subprocess
import sys
from io import BytesIO
from pathlib import Path

from verification.zeek_parser.fixtures import benchmark_rows, golden_cases
from verification.zeek_parser.reference import fixture_digest, results, verify_output


def run_cli(binary: Path, data: bytes, expected: list[dict]) -> int:
    run = subprocess.run([binary], input=data, capture_output=True, timeout=20, check=False)
    if run.returncode or run.stderr:
        raise ValueError("parser did not complete cleanly")
    return verify_output(map(json.loads, run.stdout.splitlines()), expected)


def check_broken_pipe(binary: Path) -> None:
    reader, writer = os.pipe()
    os.close(reader)
    try:
        run = subprocess.run(
            [binary],
            input=b'{"ts":1,"uid":"C1","proto":"tcp"}\n',
            stdout=writer,
            stderr=subprocess.PIPE,
            timeout=15,
            check=False,
        )
    finally:
        os.close(writer)
    if run.returncode == 0 or run.stderr.strip() != b"parser: output write failed":
        raise ValueError("parser failed to report the closed output pipe safely")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    try:
        binary = args.binary.resolve(strict=True)
        cases = list(golden_cases())
        total = 0
        for data, expected in cases:
            verify_output(results(BytesIO(data)), expected)
            total += run_cli(binary, data, expected)
        extra = b"".join(benchmark_rows(700))
        total += run_cli(binary, extra, list(results(BytesIO(extra))))
        check_broken_pipe(binary)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        message = str(error) if type(error) is ValueError else type(error).__name__
        print(f"comparison failed: {message}", file=sys.stderr)
        return 1
    print(f"{total} matching CLI outcomes; passed closed-pipe check; fixture SHA256={fixture_digest(cases)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
