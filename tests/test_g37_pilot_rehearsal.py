"""Rehearse pilot phase ordering against a real disposable PostgreSQL schema."""

from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic_ns

from sqlalchemy.orm import Session
from test_investigations import PostgreSQLSchemaTestCase

from backend.zeek_stream import Source, ingest_batch
from verification.g37_persistence import NormalLoadObserver
from verification.g37_pilot import run_pilot
from verification.g37_restart import observe_timed_restart, read_restart_observation


def native_fixture(index):
    return f'{{"uid":"Pilot{index}","ts":1700000000.{index:09},"proto":"tcp"}}\n'.encode("ascii")


class PostgreSQLPilotRehearsal:
    """Stand in for capture and fixture I/O only. Use the real application and observers."""

    def __init__(self, engine, folder):
        self.engine = engine
        self.folder = folder
        self.active = folder / "conn.log"
        self.source = Source(
            "pilot-rehearsal", self.active, "pilot-rehearsal", "offline", "fixture", "synthetic"
        )
        self.open_capture = None
        self.verified = []

    @contextmanager
    def capture(self, name):
        assert self.open_capture is None
        self.open_capture = name
        try:
            yield
        finally:
            self.open_capture = None

    def measure_baseline(self):
        assert self.open_capture == "baseline"
        (self.folder / "baseline.log").write_bytes(b"".join(native_fixture(i) for i in range(3)))

    def _ingest(self, source=None):
        with Session(self.engine) as writer:
            ingest_batch(writer, source or self.source)

    def measure_normal(self):
        assert self.open_capture == "combined"
        self.active.write_bytes(b"")
        observer = NormalLoadObserver(
            self.engine, self.source.capture_id, self.active, expected_rows=3, max_delay_ns=5 * 10**9
        )
        observer.poll()
        started = monotonic_ns()
        self.active.write_bytes(b"".join(native_fixture(i) for i in range(3)))
        self._ingest()
        observer.poll()
        return observer.finish(started, monotonic_ns())

    def measure_combined(self):
        normal = self.measure_normal()
        stopped = monotonic_ns()
        self.collect_recovery("recovery_old", normal)
        self.publish_rotation(normal)
        self.collect_recovery("recovery_new", normal)
        return self.measure_restart(normal, stopped)

    def collect_recovery(self, phase, _):
        assert self.open_capture == "combined"
        indexes = range(3, 6) if phase == "recovery_old" else range(6, 9)
        with self.active.open("ab") as stream:
            stream.write(b"".join(native_fixture(i) for i in indexes))

    def publish_rotation(self, _):
        self.active.rename(self.active.with_suffix(".log.1"))
        self.active.touch(exist_ok=False)

    def measure_restart(self, normal, stopped):
        def restart():
            self._ingest()
            self._ingest()

        return observe_timed_restart(
            self.engine,
            self.source.capture_id,
            self.active,
            normal,
            {"poll_ms": 100, "heartbeat_within_seconds": 15, "recover_within_seconds": 60},
            worker_stopped_ns=stopped,
            require_isolation=lambda: None,
            request_restart=restart,
            record_backlog=lambda _: None,
            record_observation=lambda _: None,
        )

    def verify_capture(self, phase):
        assert self.open_capture is None
        self.verified.append(phase)

    def verify_duplicate(self):
        path = self.folder / "repeat.log"
        source = Source("pilot-rehearsal-duplicate", path, "duplicate", "offline", "fixture", "synthetic")
        record = native_fixture(1)
        path.write_bytes(record)
        self._ingest(source)
        with path.open("ab") as stream:
            stream.write(record)
        self._ingest(source)
        return read_restart_observation(self.engine, source.capture_id, maximum_rows=1)


class PilotRehearsalTests(PostgreSQLSchemaTestCase):
    def test_combined_phase_preserves_exactly_nine_flows_across_two_generations(self):
        with TemporaryDirectory() as temporary:
            pilot = PostgreSQLPilotRehearsal(self.engine, Path(temporary))
            proof = run_pilot(pilot)
            self.assertEqual(pilot.verified, ["baseline", "combined"])
            self.assertEqual(proof.final.rows_seen, 9)
            self.assertEqual(len(proof.final.flows), 9)
            self.assertEqual(proof.final.backlog_bytes, 0)
            self.assertEqual(proof.final.rejected_rows, 0)
            self.assertEqual(proof.final.duplicate_rows, 0)
            self.assertEqual(len(set(row.file_identity for row in proof.final.flows)), 2)
