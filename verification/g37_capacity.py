"""Collect the Linux guest capacity counters required by the G37 pilot."""

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from shutil import disk_usage
from time import monotonic_ns


@dataclass(frozen=True)
class FilesystemCapacity:
    device_id: int
    available_bytes: int


@dataclass(frozen=True)
class CapacitySample:
    cpu_read_ns: tuple[int, int]
    cpu_ticks: tuple[int, ...]
    memory_available_bytes: int
    swap_pages: tuple[int, int]
    oom_kills: int
    filesystems: dict[str, FilesystemCapacity]
    completed_ns: int


def _sample_filesystem(path: Path) -> FilesystemCapacity:
    device = path.stat().st_dev
    available = disk_usage(path).free
    if path.stat().st_dev != device:
        raise ValueError("Filesystem changed while sampling pilot capacity")
    return FilesystemCapacity(device, available)


def sample_capacity(paths: Mapping[str, Path], *, proc_root: Path = Path("/proc")) -> CapacitySample:
    """Read aggregate CPU, available memory, swap activity and unprivileged free space."""
    if not paths:
        raise ValueError("Capacity sampling requires the pilot filesystems")

    with (proc_root / "stat").open(encoding="ascii") as stat_file:
        cpu_start = monotonic_ns()
        fields = stat_file.readline().split()
        cpu_end = monotonic_ns()
    name, *values = fields
    if name != "cpu" or len(values) < 8:
        raise ValueError("Incomplete Linux aggregate CPU counters")
    cpu_ticks = tuple(map(int, values[:8]))

    meminfo = dict(
        line.split(":", 1) for line in (proc_root / "meminfo").read_text(encoding="ascii").splitlines()
    )
    available, unit = meminfo["MemAvailable"].split()
    if unit != "kB":
        raise ValueError("Unexpected MemAvailable unit")
    memory_available_bytes = int(available) * 1024
    vmstat = dict(line.split() for line in (proc_root / "vmstat").read_text(encoding="ascii").splitlines())
    swap_pages = int(vmstat["pswpin"]), int(vmstat["pswpout"])
    oom_kills = int(vmstat["oom_kill"])
    if min((*cpu_ticks, memory_available_bytes, *swap_pages, oom_kills)) < 0:
        raise ValueError("Linux capacity counters cannot be negative")
    filesystems = {name: _sample_filesystem(path) for name, path in paths.items()}
    return CapacitySample(
        (cpu_start, cpu_end),
        cpu_ticks,
        memory_available_bytes,
        swap_pages,
        oom_kills,
        filesystems,
        monotonic_ns(),
    )


def _cpu_components(start: CapacitySample, end: CapacitySample) -> tuple[int, ...]:
    deltas = tuple(after - before for before, after in zip(start.cpu_ticks, end.cpu_ticks, strict=True))
    if end.cpu_read_ns[0] < start.cpu_read_ns[1] or any(delta < 0 for delta in deltas):
        raise ValueError("Invalid CPU window counters")
    return deltas


def require_nondecreasing_cpu(start: CapacitySample, end: CapacitySample) -> None:
    """Reject counter regressions even between the minute-boundary samples."""
    _cpu_components(start, end)


def _cpu_delta(start: CapacitySample, end: CapacitySample) -> tuple[int, int]:
    deltas = _cpu_components(start, end)
    total = sum(deltas)
    if total <= 0:
        raise ValueError("CPU window has no observed ticks")
    idle, io_wait = deltas[3:5]
    return total, total - idle - io_wait


def cpu_busy_percent(start: CapacitySample, end: CapacitySample) -> float:
    """Report the measured busy fraction between two observed counter samples."""
    total, busy = _cpu_delta(start, end)
    return 100 * busy / total


def cpu_busy_upper_bound(
    start: tuple[CapacitySample, CapacitySample], end: tuple[CapacitySample, CapacitySample]
) -> float:
    """Bound fixed-window busy time by the outer busy ticks and inner total ticks."""
    start_before, start_after = start
    end_before, end_after = end
    require_nondecreasing_cpu(start_before, start_after)
    require_nondecreasing_cpu(end_before, end_after)
    _, outer_busy = _cpu_delta(start_before, end_after)
    inner_total, _ = _cpu_delta(start_after, end_before)
    return min(100.0, 100 * outer_busy / inner_total)


def check_capacity_sample(
    start: CapacitySample, current: CapacitySample, *, min_memory_bytes: int, min_free_bytes: int
) -> None:
    """Fail the interval on a resource threshold breach or a missing filesystem sample."""
    if current.swap_pages != start.swap_pages:
        raise ValueError("Swap counters changed during the pilot")
    if current.oom_kills != start.oom_kills:
        raise ValueError("Kernel OOM kill counter changed during the pilot")
    if current.filesystems.keys() != start.filesystems.keys():
        raise ValueError("Pilot filesystem observations changed scope")
    if current.memory_available_bytes < min_memory_bytes:
        raise ValueError("Guest memory fell below the pilot minimum")
    for name, filesystem in current.filesystems.items():
        if filesystem.device_id != start.filesystems[name].device_id:
            raise ValueError(f"Pilot filesystem device changed: {name}")
        if filesystem.available_bytes < min_free_bytes:
            raise ValueError(f"Pilot filesystem fell below the free-space minimum: {name}")
