"""Drive the combined G37 window while the two capture processes stay open."""

import os
import stat
from collections.abc import Callable, Mapping
from dataclasses import asdict
from pathlib import Path
from time import monotonic_ns, sleep

from sqlalchemy.engine import Engine

from verification.g37 import MAX_NATIVE_LINE_BYTES, open_native_log_descriptor
from verification.g37_fixture import PilotFixture
from verification.g37_native_zeek import retain_native_generation
from verification.g37_normal_window import observe_normal_window
from verification.g37_persistence import NormalLoadObserver
from verification.g37_restart import RestartResult, observe_timed_restart, read_restart_observation
from verification.g37_worker import PilotWorker

_TAIL_BYTES = 3 * MAX_NATIVE_LINE_BYTES


def _file_identity(path: Path) -> tuple[int, int]:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or not info.st_ino:
        raise ValueError("Expected an identifiable regular G37 log")
    return info.st_dev, info.st_ino


def _complete_recovery_tail(active: Path, identity: tuple[int, int], offset: int) -> bool:
    try:
        if _file_identity(active) != identity:
            raise ValueError("The active Zeek log rotated before the recovery phase completed")
        with open(active, "rb", opener=open_native_log_descriptor) as source:
            info = os.fstat(source.fileno())
            if (info.st_dev, info.st_ino) != identity or info.st_size < offset:
                raise ValueError("The G37 log changed while inspecting its unread tail")
            source.seek(offset)
            unread = source.read(_TAIL_BYTES + 1)
        if _file_identity(active) != identity:
            raise ValueError("The unread generation changed during the recovery observation")
    except FileNotFoundError as error:
        raise ValueError("The active Zeek log disappeared before the recovery phase completed") from error
    if len(unread) > _TAIL_BYTES or unread.count(b"\n") > 3:
        raise ValueError("Recovery produced more than the pinned workload")
    return unread.endswith(b"\n") and unread.count(b"\n") == 3


def measure_combined_window(
    engine: Engine,
    manifest: dict,
    fixture: PilotFixture,
    worker: PilotWorker,
    workspace: Path,
    capacity_paths: Mapping[str, Path],
    *,
    require_isolation: Callable[[], None],
    verify_postgres_listener: Callable[[], None],
    record: Callable[[str, dict], None],
) -> RestartResult:
    """Observe the normal window, stop only the worker, and prove timed recovery."""
    measurement = manifest["measurement"]
    phases = manifest["phases"]
    source_id = manifest["sensor"]["source_id"]
    active = workspace / "conn.log"
    maximum_wait = measurement["flow_completion_timeout_seconds"] * 10**9
    observer = NormalLoadObserver(
        engine,
        source_id,
        active,
        expected_rows=3,
        max_delay_ns=measurement["persist_within_seconds"] * 10**9,
    )

    def normal_guard():
        require_isolation()
        worker.require_alive()

    def collect(name, expected_generation, start_offset):
        capture = phases[name]["capture"]
        require_isolation()
        start_ns = monotonic_ns()
        fixture.gate.admit(capture, start_ns)
        while monotonic_ns() <= start_ns + maximum_wait:
            require_isolation()
            if fixture.result(capture) is not None and _complete_recovery_tail(
                active, expected_generation, start_offset
            ):
                if monotonic_ns() <= start_ns + maximum_wait:
                    return
                break
            sleep(0.1)
        raise ValueError(f"G37 {name} did not produce three complete recovery records")

    with worker.running():
        normal_capture = phases["normal"]["capture"]
        normal = observe_normal_window(
            observer,
            capacity_paths,
            measurement,
            seconds=phases["normal"]["seconds"],
            require_isolation=normal_guard,
            request_fixture=lambda started: fixture.gate.admit(normal_capture, started),
            record=record,
        )
        if fixture.result(normal_capture) is None:
            raise ValueError("The normal-load fixture did not provide a complete peer receipt")
        last_line = normal[-1].line
        device, inode = last_line.file_identity
        drained = read_restart_observation(engine, source_id, maximum_rows=3)
        record("normal_drained_checkpoint", asdict(drained))
        if (
            drained.file_identity != f"{device:x}:{inode:x}"
            or drained.byte_offset != last_line.end_offset
            or drained.rows_seen != 3
            or drained.rejected_rows
            or drained.duplicate_rows
            or drained.backlog_bytes != 0
            or {flow.key for flow in drained.flows} != {item.line.flow.stream_key for item in normal}
        ):
            raise ValueError("Normal-load checkpoint was not drained before stopping the worker")
        normal_guard()
        stopped_ns = worker.stop_for_recovery()
        collect("recovery_old", last_line.file_identity, last_line.end_offset)
        rotate_by = monotonic_ns() + maximum_wait
        while True:
            require_isolation()
            if monotonic_ns() > rotate_by:
                raise ValueError("Native Zeek did not publish the recovery generation")
            if any(
                _file_identity(archive) == last_line.file_identity for archive in workspace.glob("conn.*.log")
            ):
                try:
                    active.touch(mode=0o640, exist_ok=False)
                    active.chmod(0o640)
                except FileExistsError:
                    pass
                retain_native_generation(workspace, last_line.file_identity)
                break
            sleep(0.1)
        collect("recovery_new", _file_identity(active), 0)

        def restart():
            worker.start()
            verify_postgres_listener()

        return observe_timed_restart(
            engine,
            source_id,
            active,
            normal,
            measurement,
            worker_stopped_ns=stopped_ns,
            require_isolation=require_isolation,
            request_restart=restart,
            record_backlog=lambda value: record("recovery_backlog", asdict(value)),
            record_observation=lambda value: record("restart_observation", asdict(value)),
        )
