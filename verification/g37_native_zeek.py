"""Manage the G37 sensor's native Zeek process on the approved lab interface."""

import os
import stat
import subprocess
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from math import ceil
from pathlib import Path
from time import monotonic, sleep

from ml.lab_benign import CLIENT, HTTP_PORT, LAB_INTERFACE, SENSOR, UDP_PORT
from ml.lab_registry import ZEEK_SETTINGS

_ZEEK = "/opt/zeek/bin/zeek"
_LAB_FILTER = f"host {CLIENT} and host {SENSOR} and (tcp port {HTTP_PORT} or udp port {UDP_PORT})"


def recovery_rotation_time(now: float, normal_seconds: int) -> datetime:
    """Allow for collector startup, worker shutdown, and the 60-second UDP timeout."""
    return datetime.fromtimestamp(ceil((now + normal_seconds + 120) / 60) * 60, UTC)


def retain_native_generation(workspace: Path, file_identity: tuple[int, int]) -> Path:
    """Publish a closed Zeek generation under the ingestion worker's retained name."""
    old_names = []
    for path in workspace.glob("conn.*.log"):
        info = path.lstat()
        if stat.S_ISREG(info.st_mode) and (info.st_dev, info.st_ino) == file_identity:
            old_names.append(path)
    if len(old_names) != 1:
        raise ValueError("Could not identify one closed native Zeek generation")
    active = (workspace / "conn.log").lstat()
    if not stat.S_ISREG(active.st_mode) or (active.st_dev, active.st_ino) == file_identity:
        raise ValueError("Native Zeek has no new active log generation")
    retained = workspace / "conn.log.1"
    # Linking first preserves the inode and refuses to overwrite a previous retained generation.
    os.link(old_names[0], retained, follow_symlinks=False)
    info = retained.lstat()
    if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != file_identity:
        raise ValueError("Retained native log did not preserve the closed file identity")
    old_names[0].unlink()
    return retained


@contextmanager
def native_zeek_process(
    workspace: Path,
    *,
    version: str,
    rotation_seconds: int,
    require_isolation: Callable[[], None],
    reader_gid: int | None = None,
    rotation_at: datetime | None = None,
) -> Iterator[subprocess.Popen]:
    """Wait for the packet source before admitting traffic and stop only the owned process."""
    if not 0 <= rotation_seconds <= 3600:
        raise ValueError("Native Zeek rotation interval is outside the supported pilot range")
    rotation_options = [f"Log::default_rotation_interval={rotation_seconds}secs"]
    environment = None
    if rotation_at is not None:
        if (
            rotation_seconds != 3600
            or rotation_at.tzinfo is not UTC
            or rotation_at.second
            or rotation_at.microsecond
        ):
            raise ValueError("Scheduled Zeek rotation requires an hourly interval and a whole UTC minute")
        rotation_options.append(f"log_rotate_base_time={rotation_at:%H:%M}")
        environment = {**os.environ, "TZ": "UTC"}
    require_isolation()
    observed_version = subprocess.run(
        [_ZEEK, "--version"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=True,
        text=True,
        timeout=5,
    )
    if observed_version.stdout.strip() != f"{_ZEEK} version {version}":
        raise ValueError("Native Zeek version differs from the pilot manifest")
    workspace.mkdir(mode=0o700)
    if reader_gid is not None:
        if reader_gid <= 0:
            raise ValueError("The dedicated ingestion group must be non-root")
        os.chown(workspace, -1, reader_gid)
        workspace.chmod(0o2750)
    # The worker and independent observer must be able to observe an empty generation before traffic.
    with (workspace / "conn.log").open("xb"):
        pass
    if reader_gid is not None:
        (workspace / "conn.log").chmod(0o640)
    diagnostics = workspace / "zeek-diagnostics.txt"
    with diagnostics.open("xb") as output:
        require_isolation()
        child = subprocess.Popen(
            [
                _ZEEK,
                "-i",
                LAB_INTERFACE,
                "-f",
                _LAB_FILTER,
                *ZEEK_SETTINGS,
                *rotation_options,
            ],
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.STDOUT,
            cwd=workspace,
            env=environment,
            umask=0o027,
        )
    ready_by = monotonic() + 15
    completed = False
    try:
        while True:
            require_isolation()
            if child.poll() is not None:
                raise ValueError("Native Zeek exited before the packet source became ready")
            with diagnostics.open("rb") as status:
                ready = f"listening on {LAB_INTERFACE}\n".encode() in status.read(65536)
            if ready:
                break
            if monotonic() >= ready_by:
                raise ValueError("Timed out waiting for the native Zeek packet source")
            sleep(0.05)
        yield child
        completed = True
    finally:
        existing_exit = child.poll()
        if existing_exit is None:
            child.terminate()
            try:
                stopped = child.wait(timeout=10)
            except subprocess.TimeoutExpired as error:
                child.kill()
                child.wait(timeout=5)
                raise ValueError("Native Zeek had to be killed before it finalized its evidence") from error
            if completed and stopped != 0:
                raise ValueError("Native Zeek stopped without finalizing its evidence")
        elif completed:
            raise ValueError("Native Zeek exited before the capture was complete")
