"""Keep capacity sampling active across startup, capture, rotation, and recovery."""

import os
import subprocess
from collections.abc import Mapping
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from threading import Event, Thread
from time import monotonic_ns

from verification.g37_capacity import check_capacity_sample, require_nondecreasing_cpu, sample_capacity


def process_capacity(
    processes: Mapping[str, int], *, proc_root: Path = Path("/proc"), page_bytes: int | None = None
) -> dict:
    """Read CPU and RSS for the owned process lifetime identified by PID and start time."""
    page_size = os.sysconf("SC_PAGE_SIZE") if page_bytes is None else page_bytes
    samples = {}
    for role, pid in processes.items():
        try:
            stat_text = (proc_root / str(pid) / "stat").read_text(encoding="utf-8")
        except FileNotFoundError:
            samples[role] = {"pid": pid, "state": "exited"}
            continue
        prefix, closing, remainder = stat_text.rpartition(")")
        fields = remainder.split()
        if not closing or not prefix.startswith(f"{pid} (") or len(fields) < 22:
            raise ValueError("Invalid Linux process capacity counters")
        user, system, start, resident = (int(fields[position]) for position in (11, 12, 19, 21))
        if min(user, system, start, resident) < 0:
            raise ValueError("Negative Linux process capacity counter")
        samples[role] = {
            "pid": pid,
            "start_ticks": start,
            "user_ticks": user,
            "system_ticks": system,
            "rss_bytes": resident * page_size,
        }
    return samples


def _kernel_cursor() -> str:
    result = subprocess.run(
        ["journalctl", "-k", "--boot", "--lines=1", "--show-cursor", "--no-pager"],
        capture_output=True,
        text=True,
        check=True,
        timeout=5,
    )
    for line in result.stdout.splitlines():
        if line.startswith("-- cursor: "):
            return line.removeprefix("-- cursor: ")
    raise ValueError("No readable kernel journal cursor for pilot OOM checks")


def _check_oom(cursor: str) -> None:
    result = subprocess.run(
        ["journalctl", "-k", "--boot", f"--after-cursor={cursor}", "--no-pager", "--output=cat"],
        capture_output=True,
        text=True,
        check=True,
        timeout=5,
    )
    if any(
        indicator in result.stdout.casefold()
        for indicator in ("out of memory", "oom-kill", "oom killer", "oom-killer")
    ):
        raise ValueError("Kernel journal recorded an OOM event during the pilot")


@contextmanager
def monitor_capture_capacity(paths, measurement, record, processes=None):
    """Sample each second and expose a guard which propagates a failed observation."""
    interval_ns = measurement["resource_sample_ms"] * 10**6
    if interval_ns != 10**9:
        raise ValueError("G37 requires one-second capacity observations")
    minima = {
        "min_memory_bytes": measurement["min_available_memory_mib"] * 1024**2,
        "min_free_bytes": measurement["min_available_filesystem_mib"] * 1024**2,
    }
    cursor = _kernel_cursor()

    def sample():
        result = sample_capacity(paths)
        detail = asdict(result)
        if processes is not None:
            detail["processes"] = process_capacity(processes())
        record("capture_capacity", detail)
        return result

    initial = sample()
    check_capacity_sample(initial, initial, **minima)
    stop = Event()
    failures = []
    latest = initial

    def check_sample():
        nonlocal latest
        current = sample()
        require_nondecreasing_cpu(latest, current)
        check_capacity_sample(initial, current, **minima)
        latest = current
        return current

    def background():
        due_ns = initial.completed_ns + interval_ns
        try:
            while not stop.wait(max(0, due_ns - monotonic_ns()) / 10**9):
                current = check_sample()
                if current.completed_ns >= due_ns + interval_ns or monotonic_ns() >= due_ns + interval_ns:
                    raise ValueError("Continuous pilot capacity sample missed its interval")
                due_ns += interval_ns
        except Exception as error:
            failures.append(error)

    def require_healthy():
        if failures:
            raise ValueError("Continuous pilot capacity observation failed") from failures[0]

    sampler = Thread(target=background, daemon=True, name="g37-capacity")

    def finish():
        stop.set()
        sampler.join(timeout=2)
        if sampler.is_alive():
            raise ValueError("Continuous pilot capacity sampler did not stop")
        check_sample()
        _check_oom(cursor)
        require_healthy()

    sampler.start()
    try:
        yield require_healthy
    except BaseException as primary:
        try:
            finish()
        except Exception as cleanup:
            primary.add_note(f"Final capacity observation failed: {cleanup}")
        raise
    else:
        finish()
