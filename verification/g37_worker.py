"""Manage the pilot's one disposable connected-sensor worker process."""

import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from time import monotonic_ns

from ml.lab_registry import identifier


class PilotWorker:
    def __init__(
        self,
        *,
        source_id,
        log: Path,
        site,
        observation_point,
        zeek_version,
        application_root: Path,
        diagnostics: Path,
        uid: int,
        gid: int,
    ):
        if uid <= 0 or gid <= 0:
            raise ValueError("The pilot ingestion worker requires a non-root guest identity")
        self._arguments = [
            sys.executable,
            "-B",
            "-m",
            "backend.zeek_stream",
            identifier(source_id),
            str(log.absolute()),
            "--environment",
            identifier(site),
            "--observation-point",
            identifier(observation_point),
            "--zeek-version",
            zeek_version,
        ]
        self._cwd = application_root
        self._diagnostics = diagnostics
        self._uid = uid
        self._gid = gid
        self._child = None

    @property
    def pid(self) -> int | None:
        child = self._child
        return child.pid if child is not None else None

    def start(self) -> None:
        if self._child is not None:
            raise ValueError("The owned worker must be stopped before another start")
        with self._diagnostics.open("ab") as output:
            self._child = subprocess.Popen(
                self._arguments,
                cwd=self._cwd,
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.STDOUT,
                user=self._uid,
                group=self._gid,
                extra_groups=(),
                umask=0o077,
            )

    def require_alive(self) -> None:
        if self._child is None or self._child.poll() is not None:
            raise ValueError("The owned pilot ingestion worker exited unexpectedly")

    def stop_for_recovery(self) -> int:
        """Kill and reap just the owned worker before admitting recovery traffic."""
        self.require_alive()
        self._child.kill()
        self._child.wait(timeout=5)
        self._child = None
        return monotonic_ns()

    def close(self) -> None:
        if self._child is None:
            return
        if self._child.poll() is None:
            self._child.terminate()
        try:
            self._child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self._child.kill()
            self._child.wait(timeout=5)
        self._child = None

    @contextmanager
    def running(self):
        self.start()
        try:
            yield self
        finally:
            self.close()
