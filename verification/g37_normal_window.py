"""Run the fixed normal-load measurement window once capture is ready."""

from collections.abc import Callable, Mapping
from dataclasses import asdict
from pathlib import Path
from time import monotonic_ns, sleep

from verification.g37_capacity import (
    check_capacity_sample,
    cpu_busy_percent,
    cpu_busy_upper_bound,
    require_nondecreasing_cpu,
    sample_capacity,
)
from verification.g37_persistence import NormalLoadObserver, PersistenceObservation

_NS_PER_SECOND = 10**9


def observe_normal_window(
    observer: NormalLoadObserver | None,
    paths: Mapping[str, Path],
    measurement: Mapping[str, int],
    *,
    seconds: int,
    require_isolation: Callable[[], None],
    request_fixture: Callable[[int], None],
    record: Callable[[str, dict], None],
) -> tuple[PersistenceObservation, ...]:
    """Sample a fixed window and observe persistence only during normal load."""
    phase = "normal" if observer is not None else "baseline"
    poll_ns = measurement["poll_ms"] * 10**6
    capacity_ns = measurement["resource_sample_ms"] * 10**6
    window_ns = seconds * _NS_PER_SECOND
    if poll_ns <= 0 or capacity_ns <= 0 or window_ns <= 0 or window_ns % (3 * capacity_ns):
        raise ValueError("Normal load requires three equally spaced CPU windows")
    cpu_stride = window_ns // (3 * capacity_ns)
    limits = {
        "min_memory_bytes": measurement["min_available_memory_mib"] * 1024**2,
        "min_free_bytes": measurement["min_available_filesystem_mib"] * 1024**2,
    }

    require_isolation()
    if observer is not None:
        record("persistence_poll", asdict(observer.poll()))
    baseline = sample_capacity(paths)
    check_capacity_sample(baseline, baseline, **limits)
    record("capacity_sample", asdict(baseline))
    started = monotonic_ns()
    if started - baseline.cpu_read_ns[1] >= capacity_ns:
        raise ValueError("The starting CPU sample is outside the normal-load start interval")
    deadline = started + window_ns
    record(f"{phase}_window_start", {"monotonic_ns": started, "deadline_ns": deadline})
    first = sample_capacity(paths)
    record("capacity_sample", asdict(first))
    if first.cpu_read_ns[0] < started or first.completed_ns >= started + capacity_ns:
        raise ValueError("The first in-phase capacity sample missed its scheduled interval")
    check_capacity_sample(baseline, first, **limits)
    require_nondecreasing_cpu(baseline, first)
    request_fixture(started)
    if monotonic_ns() - started > measurement["launch_within_seconds"] * _NS_PER_SECOND:
        raise ValueError("The normal-load fixture was not requested within its start window")

    start_cpu = baseline, first
    start_boundary_ns = started
    previous_sample = first
    next_poll = started + poll_ns
    sample_index = 1
    next_capacity = started + capacity_ns
    while next_capacity <= deadline:
        delay_ns = min(next_poll, next_capacity, deadline) - monotonic_ns()
        if delay_ns > 0:
            sleep(delay_ns / _NS_PER_SECOND)
        require_isolation()
        now = monotonic_ns()
        if now >= next_capacity:
            sample = sample_capacity(paths)
            record("capacity_sample", asdict(sample))
            if sample.cpu_read_ns[0] < next_capacity or sample.completed_ns >= next_capacity + capacity_ns:
                raise ValueError("Normal-load capacity sampling missed a scheduled interval")
            check_capacity_sample(baseline, sample, **limits)
            require_nondecreasing_cpu(previous_sample, sample)
            if sample_index % cpu_stride == 0:
                end_before = sample if sample.cpu_read_ns[1] <= next_capacity else previous_sample
                if end_before.cpu_read_ns[1] > next_capacity:
                    raise ValueError("CPU samples do not bracket the scheduled window")
                end_cpu = end_before, sample
                busy = cpu_busy_upper_bound(start_cpu, end_cpu)
                record(
                    "cpu_window",
                    {
                        "scheduled_ns": (start_boundary_ns, next_capacity),
                        "phase": phase,
                        "start_reads_ns": tuple(item.cpu_read_ns for item in start_cpu),
                        "end_reads_ns": tuple(item.cpu_read_ns for item in end_cpu),
                        "measured_busy_percent": cpu_busy_percent(start_cpu[0], end_cpu[1]),
                        "busy_upper_bound_percent": busy,
                    },
                )
                if observer is not None and busy >= measurement["cpu_minute_busy_limit_percent_exclusive"]:
                    raise ValueError("Normal-load CPU window reached the exclusive busy limit")
                start_cpu = end_cpu
                start_boundary_ns = next_capacity
            previous_sample = sample
            sample_index += 1
            next_capacity += capacity_ns
        if next_poll < deadline and now >= next_poll:
            if observer is not None:
                record("persistence_poll", asdict(observer.poll()))
            next_poll = started + ((monotonic_ns() - started) // poll_ns + 1) * poll_ns
        elif next_poll >= deadline:
            next_poll = deadline

    require_isolation()
    observations = observer.finish(started, deadline) if observer is not None else ()
    for evidence in observations:
        record("committed_row", asdict(evidence))
    record(f"{phase}_window_end", {"monotonic_ns": monotonic_ns(), "deadline_ns": deadline})
    return observations
