"""Assemble the approved G37 measurements on the replacement sensor guest."""

import json
import os
import subprocess
import sys
from contextlib import contextmanager
from dataclasses import asdict, is_dataclass
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from threading import Lock
from time import monotonic_ns, sleep, time

from sqlalchemy.exc import NoResultFound

from ml.lab_benign import LAB_INTERFACE, settings_for_capture, verify_isolation
from ml.lab_zeek import read_flows
from verification.g37 import flow_identity
from verification.g37_capacity_watch import monitor_capture_capacity
from verification.g37_combined import measure_combined_window
from verification.g37_fixture import PilotFixture, serve_pilot_fixture
from verification.g37_isolation import observe_postgresql_listener, route_change_monitor
from verification.g37_live_capture import capture_live_window, validate_fixture_receipts, validate_recording
from verification.g37_native_zeek import recovery_rotation_time
from verification.g37_normal_window import observe_normal_window
from verification.g37_pilot import run_pilot
from verification.g37_restart import CommittedFlow, read_restart_observation
from verification.g37_worker import PilotWorker

_SECOND = 10**9
_POSTGRES_UNIT = "postgresql@16-main.service"


def _json_default(value):
    if is_dataclass(value):
        return asdict(value)
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, frozenset):
        return sorted(value, key=repr)
    raise TypeError(f"Unsupported pilot evidence type: {type(value).__name__}")


class GuestPilot:
    def __init__(
        self, root, app_root, manifest, sessions, route_probes, engine, uid, gid, require_host_boundary
    ):
        if uid <= 0 or gid <= 0:
            raise ValueError("G37 requires an unprivileged ingestion worker")
        root.mkdir(mode=0o700)
        os.chown(root, -1, gid)
        root.chmod(0o750)
        self.root = root
        self.app_root = app_root
        self.manifest = manifest
        self.engine = engine
        self.uid = uid
        self.gid = gid
        self.require_host_boundary = require_host_boundary
        self.route_probes = route_probes
        self.fixture = PilotFixture(
            sessions,
            route_probes,
            self.require_isolation,
            lambda name, receipt: self.record("fixture_complete", {"capture": name, "receipt": receipt}),
        )
        self._routes = None
        self._capacity_check = None
        self._current = None
        self._worker = None
        self._postgres_pid = None
        self._cpu_windows = {"baseline": [], "normal": []}
        self._restart = None
        self._captures = {}
        self._lock = Lock()
        self._event_file = root / "pilot-events.jsonl"
        self._event_file.touch(exist_ok=False, mode=0o600)

    def execute(self):
        """Keep the approved control service and route monitor within the run lifetime."""
        self.require_host_boundary()
        settings_for_capture()
        with route_change_monitor(capture_interface=LAB_INTERFACE) as routes:
            self._routes = routes
            try:
                self.fixture.isolation = verify_isolation("sensor", self.route_probes)
                self.require_isolation()
                with serve_pilot_fixture(self.fixture):
                    self.fixture.wait_for_peer()
                    result = run_pilot(self)
                    self.require_isolation()
                self.record("guest_measurements_complete", {"rows": result.final.rows_seen})
                return result
            except Exception as error:
                self.record(
                    "guest_measurements_failed",
                    {
                        "error": str(error),
                        "cause_type": type(error.__cause__).__name__ if error.__cause__ else None,
                        "notes": getattr(error, "__notes__", []),
                    },
                )
                raise
            finally:
                self._routes = None

    def record(self, label, detail):
        line = json.dumps(
            {"type": label, "monotonic_ns": monotonic_ns(), "detail": detail}, default=_json_default
        )
        with self._lock, self._event_file.open("a", encoding="utf-8") as stream:
            stream.write(line + "\n")
            if label == "cpu_window":
                self._cpu_windows[detail["phase"]].append(detail)

    def require_isolation(self):
        self.require_host_boundary()
        if self._routes is None:
            raise ValueError("Pilot guest route monitor is unavailable")
        self._routes.require_unchanged()
        for path in ("ipv4/ip_forward", "ipv6/conf/all/forwarding"):
            if (Path("/proc/sys/net") / path).read_text(encoding="ascii").strip() != "0":
                raise ValueError("Pilot guest forwarding changed")
        if self._capacity_check is not None:
            self._capacity_check()

    def _check_postgres(self):
        pid = int(Path("/run/postgresql/16-main.pid").read_text(encoding="ascii"))
        self.record("postgresql_listener", {"inventory": observe_postgresql_listener(5432, pid)})
        self._postgres_pid = pid

    def _owned_processes(self):
        processes = {}
        current, worker = self._current, self._worker
        if current is not None:
            processes.update(zeek=current.zeek_pid, recorder=current.recorder.process.pid)
        if worker is not None and (worker_pid := worker.pid) is not None:
            processes["worker"] = worker_pid
        if self._postgres_pid is not None:
            processes["postgresql"] = self._postgres_pid
        return processes

    def _record_sizes(self, label, endpoint, combined, capture):
        native_sizes = {}
        pcap_bytes = None
        if capture is not None:
            native_sizes = {path.name: path.stat().st_size for path in capture.workspace.glob("conn*.log*")}
            if capture.recorder.path.is_file():
                pcap_bytes = capture.recorder.path.stat().st_size
        database_bytes = None
        if combined:
            with self.engine.begin() as connection:
                connection.exec_driver_sql("SET TRANSACTION READ ONLY")
                connection.exec_driver_sql("SET LOCAL statement_timeout = '1s'")
                database_bytes = connection.exec_driver_sql(
                    "SELECT pg_database_size(current_database())"
                ).scalar_one()
        self.record(
            "capture_sizes",
            {
                "phase": label,
                "endpoint": endpoint,
                "native_bytes": native_sizes,
                "pcap_bytes": pcap_bytes,
                "database_bytes": database_bytes,
            },
        )

    @contextmanager
    def capture(self, label):
        self.require_isolation()
        self.record("guest_isolation_before", verify_isolation("sensor", self.route_probes))
        combined = label == "combined"
        initial = subprocess.run(
            ["systemctl", "is-active", _POSTGRES_UNIT], capture_output=True, text=True, timeout=5
        )
        if initial.stdout.strip() not in {"active", "inactive"}:
            raise ValueError("Could not determine the pilot PostgreSQL unit state")
        originally_active = initial.stdout.strip() == "active"
        measurement = self.manifest["measurement"]
        paths = {"capture_and_native_logs": self.root}
        if combined:
            paths["postgresql"] = Path("/var/lib/postgresql/16/main")
        try:
            if combined != originally_active:
                self._set_postgres(combined)
            if combined:
                self._check_postgres()
            with monitor_capture_capacity(paths, measurement, self.record, self._owned_processes) as capacity:
                self._capacity_check = capacity
                rotation_at = None
                if combined:
                    rotation_at = recovery_rotation_time(time(), self.manifest["phases"]["normal"]["seconds"])
                    self.record("native_rotation_schedule", {"scheduled_utc": rotation_at.isoformat()})
                with capture_live_window(
                    self.root,
                    label,
                    version=self.manifest["sensor"]["zeek_baseline_version"],
                    rotation_seconds=3600 if combined else 0,
                    require_isolation=self.require_isolation,
                    reader_gid=self.gid if combined else None,
                    rotation_at=rotation_at,
                ) as current:
                    self._current = current
                    try:
                        self._record_sizes(label, "start", combined, current)
                        yield
                    finally:
                        self._captures[label] = current
        finally:
            primary = sys.exception()
            self._capacity_check = None
            self._current = None
            try:
                if label in self._captures:
                    current = self._captures[label]
                    self.record(
                        "interface_rx_drops", {"before": current.receive_start, "after": current.receive_end}
                    )
                self.record("guest_isolation_after", verify_isolation("sensor", self.route_probes))
                if combined:
                    self._check_postgres()
                self._record_sizes(label, "end", combined, self._captures.get(label))
            except Exception as cleanup:
                if primary is None:
                    raise
                primary.add_note(f"Failed to collect final boundary evidence: {cleanup}")
            finally:
                self._postgres_pid = None
                active_error = sys.exception()
                try:
                    if combined != originally_active:
                        self._set_postgres(originally_active)
                except Exception as cleanup:
                    if active_error is None:
                        raise
                    active_error.add_note(f"Failed to restore initial PostgreSQL state: {cleanup}")

    def _set_postgres(self, active):
        subprocess.run(["systemctl", "start" if active else "stop", _POSTGRES_UNIT], check=True, timeout=30)

    def measure_baseline(self):
        phase = self.manifest["phases"]["baseline"]
        observe_normal_window(
            None,
            {"capture_and_native_logs": self.root},
            self.manifest["measurement"],
            seconds=phase["seconds"],
            require_isolation=self.require_isolation,
            request_fixture=lambda started: self.fixture.gate.admit(phase["capture"], started),
            record=self.record,
        )
        if self.fixture.result(phase["capture"]) is None:
            raise ValueError("Baseline fixture did not complete within its window")

    def measure_combined(self):
        sensor = self.manifest["sensor"]
        workspace = self._current.workspace
        worker = PilotWorker(
            source_id=sensor["source_id"],
            log=workspace / "conn.log",
            site=sensor["site"],
            observation_point=sensor["observation_point"],
            zeek_version=sensor["zeek_baseline_version"],
            application_root=self.app_root,
            diagnostics=self.root / "ingestion-worker.log",
            uid=self.uid,
            gid=self.gid,
        )
        self._worker = worker
        try:
            result = measure_combined_window(
                self.engine,
                self.manifest,
                self.fixture,
                worker,
                workspace,
                {"capture_and_native_logs": self.root, "postgresql": Path("/var/lib/postgresql/16/main")},
                require_isolation=self.require_isolation,
                verify_postgres_listener=self._check_postgres,
                record=self.record,
            )
        finally:
            self._worker = None
        self._check_postgres()
        self._restart = result
        if any(len(windows) != 3 for windows in self._cpu_windows.values()):
            raise ValueError("G37 needs all three CPU windows for both captures")
        self.record("cpu_window_comparison", self._cpu_windows)
        return result

    def verify_capture(self, label):
        capture = self._captures[label]
        phases = self.manifest["phases"]
        names = ("baseline",) if label == "baseline" else ("normal", "recovery_old", "recovery_new")
        flows = []
        native_keys = set()
        for path in sorted(capture.workspace.glob("conn*.log*")):
            if not path.is_file() or path.is_symlink():
                raise ValueError("Native evidence was not a regular file")
            info = path.stat()
            with path.open("rb") as stream:
                content = stream.read(1024**2 + 1)
            if len(content) > 1024**2 or (content and not content.endswith(b"\n")):
                raise ValueError("Native evidence was oversized or contained a partial record")
            sha = sha256(content).hexdigest()
            flows.extend(read_flows(path, sha, max_bytes=1024**2))
            offset = 0
            for line in content.splitlines(keepends=True):
                flow = flow_identity(line)
                native_keys.add(
                    CommittedFlow(
                        flow.stream_key,
                        flow.timestamp_ns,
                        f"{info.st_dev:x}:{info.st_ino:x}",
                        offset,
                    )
                )
                offset += len(line)
            self.record("native_log", {"name": path.name, "sha256": sha})
        if label == "combined" and (self._restart is None or native_keys != self._restart.final.flows):
            raise ValueError("Sealed native files do not match the nine committed rows")
        requested_captures = tuple(phases[name]["capture"] for name in names)
        receipts = validate_fixture_receipts(capture, self.fixture, requested_captures, flows)
        packet_evidence = validate_recording(self.root, capture, flows, expected_flows=3 * len(names))
        self.record("capture_evidence", {"phase": label, "receipts": receipts, **packet_evidence})

    def verify_duplicate(self):
        self.require_isolation()
        sensor = self.manifest["sensor"]
        original = self._captures["combined"].workspace / "conn.log.1"
        with original.open("rb") as stream:
            line = stream.readline(65537)
        if len(line) > 65536 or not line.endswith(b"\n"):
            raise ValueError("No complete native line for the duplicate control")
        path = self.root / "duplicate-control.log"
        with path.open("xb") as output:
            output.write(line)
        source_id = "dup-" + sensor["source_id"][:60]
        os.chown(path, -1, self.gid)
        path.chmod(0o640)
        worker = PilotWorker(
            source_id=source_id,
            log=path,
            site=sensor["site"],
            observation_point=sensor["observation_point"],
            zeek_version=sensor["zeek_baseline_version"],
            application_root=self.app_root,
            diagnostics=self.root / "duplicate-worker.log",
            uid=self.uid,
            gid=self.gid,
        )
        limit = self.manifest["measurement"]["duplicate_within_seconds"] * _SECOND
        with worker.running():
            before = self._wait_for_duplicate(worker, source_id, len(line), monotonic_ns() + limit)
            if len(before.flows) != 1 or before.duplicate_rows or before.byte_offset != len(line):
                raise ValueError("Duplicate control source did not start with one verified flow")
            started = monotonic_ns()
            with path.open("ab") as output:
                output.write(line)
            after = self._wait_for_duplicate(worker, source_id, 2 * len(line), started + limit)
        if (
            after.completed_ns - started > self.manifest["measurement"]["duplicate_within_seconds"] * _SECOND
            or after.flows != before.flows
            or after.duplicate_rows != 1
            or after.byte_offset != 2 * len(line)
            or after.backlog_bytes != 0
            or after.rejected_rows
        ):
            raise ValueError("Duplicate control did not demonstrate one committed duplicate")
        self.record("duplicate_control", asdict(after))

    def _wait_for_duplicate(self, worker, source, end_offset, deadline):
        while monotonic_ns() <= deadline:
            self.require_isolation()
            worker.require_alive()
            try:
                state = read_restart_observation(self.engine, source, maximum_rows=1)
            except NoResultFound:
                pass
            else:
                if state.completed_ns <= deadline and state.byte_offset >= end_offset:
                    return state
            sleep(0.1)
        raise ValueError("Duplicate control checkpoint did not advance within its deadline")
