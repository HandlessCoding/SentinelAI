"""Check the G37 observer against fixed vectors and committed stream rows."""

import os
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from dataclasses import replace
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic_ns, sleep

from sqlalchemy import event, select, update
from sqlalchemy.orm import Session
from test_investigations import PostgreSQLSchemaTestCase

from backend.models import ZeekFlow, ZeekStream
from backend.zeek_stream import Source, ingest_batch, run_worker
from verification.g37 import NativeLineObserver, flow_identity, load_manifest, persistence_upper_bound_ns
from verification.g37_persistence import NormalLoadObserver
from verification.g37_recovery import capture_recovery_backlog, verify_recovery_files
from verification.g37_restart import RestartObserver, observe_timed_restart, read_restart_observation

ROOT = Path(__file__).resolve().parents[1]
FIRST = b'{"uid":"CG37","ts":1700000000.123456789,"proto":"tcp"}\n'
SECOND = FIRST.replace(b"123456789", b"123456790")


class ObserverTests(unittest.TestCase):
    def test_native_line_observation_brackets_completion_and_preserves_offsets(self):
        with TemporaryDirectory() as folder:
            log = Path(folder) / "conn.log"
            log.write_bytes(b"")
            observer = NativeLineObserver(log)
            self.assertEqual(observer.poll(), [])
            log.write_bytes(FIRST[:-1])
            before_incomplete = monotonic_ns()
            self.assertEqual(observer.poll(), [])
            after_incomplete = monotonic_ns()
            with log.open("ab") as stream:
                stream.write(b"\n" + SECOND)
            before_complete = monotonic_ns()
            first, second = observer.poll()
            after_complete = monotonic_ns()

            self.assertEqual((first.start_offset, first.end_offset), (0, len(FIRST)))
            self.assertEqual((second.start_offset, second.end_offset), (len(FIRST), len(FIRST + SECOND)))
            self.assertEqual(first.flow.timestamp_ns, 1700000000123456789)
            self.assertEqual(second.flow.timestamp_ns, 1700000000123456790)
            for observation in (first, second):
                self.assertEqual(observation.file_identity, (log.stat().st_dev, log.stat().st_ino))
                self.assertLessEqual(before_incomplete, observation.last_incomplete_start_ns)
                self.assertLessEqual(observation.last_incomplete_start_ns, after_incomplete)
                self.assertLessEqual(before_complete, observation.first_complete_end_ns)
                self.assertLessEqual(observation.first_complete_end_ns, after_complete)
            self.assertEqual(observer.poll(), [])

    def test_native_line_observer_rejects_unbracketed_and_replaced_logs(self):
        with TemporaryDirectory() as folder:
            log = Path(folder) / "conn.log"
            log.write_bytes(FIRST)
            with self.assertRaisesRegex(ValueError, "precede complete"):
                NativeLineObserver(log).poll()

            log.write_bytes(b"")
            observer = NativeLineObserver(log)
            self.assertEqual(observer.poll(), [])
            log.rename(log.with_suffix(".log.1"))
            log.write_bytes(SECOND)
            with self.assertRaisesRegex(ValueError, "changed generation"):
                observer.poll()

    def test_native_line_observer_rejects_truncation_and_oversized_incomplete_lines(self):
        with TemporaryDirectory() as folder:
            log = Path(folder) / "conn.log"
            log.write_bytes(b"")
            observer = NativeLineObserver(log)
            self.assertEqual(observer.poll(), [])
            log.write_bytes(FIRST)
            self.assertEqual(len(observer.poll()), 1)
            log.write_bytes(b"")
            with self.assertRaisesRegex(ValueError, "shrank"):
                observer.poll()

            log.write_bytes(b"a" * 65536)
            with self.assertRaisesRegex(ValueError, "Incomplete native line exceeded"):
                NativeLineObserver(log).poll()

    def test_native_line_observer_rejects_changes_to_an_observed_partial_line(self):
        with TemporaryDirectory() as folder:
            log = Path(folder) / "conn.log"
            log.write_bytes(FIRST[:-1])
            observer = NativeLineObserver(log)
            self.assertEqual(observer.poll(), [])
            log.write_bytes(SECOND)
            with self.assertRaisesRegex(ValueError, "changed"):
                observer.poll()
            log.write_bytes(b"")
            with self.assertRaisesRegex(ValueError, "shrank"):
                observer.poll()

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX named pipe")
    def test_native_line_observer_rejects_a_named_pipe(self):
        with TemporaryDirectory() as folder:
            log = Path(folder) / "conn.log"
            os.mkfifo(log)
            with self.assertRaisesRegex(ValueError, "identifiable regular"):
                NativeLineObserver(log).poll()

    def test_pins_the_approved_fixture(self):
        manifest = load_manifest(ROOT)
        self.assertEqual(manifest["fixture"]["flows"], ["tcp", "tcp", "udp"])
        self.assertEqual(manifest["measurement"]["poll_ms"], 100)

    def test_nanosecond_identity_and_invalid_timestamp(self):
        identity = flow_identity(FIRST)
        self.assertEqual((identity.uid, identity.timestamp_ns), ("CG37", 1700000000123456789))
        self.assertNotEqual(identity.stream_key, flow_identity(SECOND).stream_key)
        largest = b'{"uid":"CG37","ts":9223372036.854775807,"proto":"tcp"}\n'
        self.assertEqual(flow_identity(largest).timestamp_ns, 2**63 - 1)
        for raw in (FIRST.replace(b"123456789", b"1234567891"), b'{"uid":"CG37"}'):
            with self.assertRaises(ValueError):
                flow_identity(raw)
        for raw in (largest.replace(b"854775807", b"854775808"), FIRST + b" " * 65536):
            with self.assertRaises(ValueError):
                flow_identity(raw)

    def test_conservative_monotonic_bound_requires_ordered_evidence(self):
        self.assertEqual(persistence_upper_bound_ns(120, 170, 200), 80)
        with self.assertRaises(ValueError):
            persistence_upper_bound_ns(180, 170, 200)


class CommittedIdentityTests(PostgreSQLSchemaTestCase):
    def test_timed_restart_matches_all_six_recovery_rows_to_committed_generations(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "conn.log"
            lines = [FIRST.replace(b"CG37", f"Recovery{index}".encode("ascii")) for index in range(9)]
            original = b"".join(lines[:3])
            path.write_bytes(b"")
            source = Source("pilot-restart", path, "session", "development", "fixture", "synthetic")
            normal = NormalLoadObserver(
                self.engine, source.capture_id, path, expected_rows=3, max_delay_ns=5 * 10**9
            )
            normal.poll()
            phase_start = monotonic_ns()
            path.write_bytes(original)
            with Session(self.engine) as writer:
                ingest_batch(writer, source)
            worker_stopped = monotonic_ns()
            normal.poll()
            normal_proof = normal.finish(phase_start, monotonic_ns())
            before = read_restart_observation(self.engine, source.capture_id, maximum_rows=9)
            self.assertEqual((before.rows_seen, before.backlog_bytes), (3, 0))

            with path.open("ab") as stream:
                stream.write(b"".join(lines[3:6]))
            identity = path.stat().st_dev, path.stat().st_ino
            path.rename(path.with_suffix(".log.1"))
            path.write_bytes(b"".join(lines[6:]))
            backlog = capture_recovery_backlog(
                path, identity, len(original), prior_keys={flow.key for flow in before.flows}
            )
            requested = monotonic_ns()
            timers = {
                "heartbeat_limit_ns": 15 * 10**9,
                "drain_limit_ns": 60 * 10**9,
                "worker_stopped_ns": worker_stopped,
                "normal": normal_proof,
            }
            late = RestartObserver(before, backlog, requested, **timers)
            last = normal_proof[-1]
            wrong_offset = replace(last, line=replace(last.line, end_offset=last.line.end_offset + 1))
            with self.assertRaisesRegex(ValueError, "drained, clean checkpoint"):
                RestartObserver(
                    before, backlog, requested, **{**timers, "normal": (*normal_proof[:-1], wrong_offset)}
                )
            snapshots = []
            captured = []
            restart_requests = []

            def advance_worker():
                with Session(self.engine) as writer:
                    ingest_batch(writer, source)

            def restart():
                restart_requests.append(True)
                advance_worker()

            def observe(snapshot):
                snapshots.append(snapshot)
                if snapshot.rows_seen == 6:
                    advance_worker()

            result = observe_timed_restart(
                self.engine,
                source.capture_id,
                path,
                normal_proof,
                {"poll_ms": 100, "heartbeat_within_seconds": 15, "recover_within_seconds": 60},
                worker_stopped_ns=worker_stopped,
                require_isolation=lambda: None,
                request_restart=restart,
                record_backlog=captured.append,
                record_observation=observe,
            )
            self.assertEqual(restart_requests, [True])
            self.assertEqual(captured, [backlog])
            _, recovering, finished = snapshots
            premature = RestartObserver(before, backlog, requested, **timers)
            with self.assertRaisesRegex(ValueError, "out of order"):
                premature.check(replace(recovering, started_ns=requested - 1))
            with self.assertRaisesRegex(ValueError, "heartbeat"):
                late.check(replace(recovering, completed_ns=requested + timers["heartbeat_limit_ns"] + 1))
            self.assertEqual(result.heartbeat_ns, recovering.completed_ns)
            self.assertEqual(result.drained_ns, finished.completed_ns)
            self.assertEqual(finished.rows_seen, 9)
            self.assertEqual(finished.backlog_bytes, 0)
            verify_recovery_files(path, backlog)

    def test_normal_load_matches_only_independently_committed_rows_from_the_pilot_source(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "conn.log"
            other_path = Path(folder) / "other.log"
            path.write_bytes(b"")
            other_path.write_bytes(FIRST)
            source = Source("pilot-normal", path, "session", "development", "fixture", "synthetic")
            other = Source("pilot-other", other_path, "session", "development", "fixture", "synthetic")
            observer = NormalLoadObserver(
                self.engine, source.capture_id, path, expected_rows=1, max_delay_ns=5 * 10**9
            )
            ready = observer.poll()
            self.assertEqual(ready.committed, ())
            self.assertLessEqual(ready.database_read_ns[1], ready.native_read_ns[0])
            phase_start = monotonic_ns()
            with Session(self.engine) as writer:
                ingest_batch(writer, other)
            path.write_bytes(FIRST)
            pending = observer.poll()
            self.assertEqual(pending.committed, ())
            self.assertLessEqual(pending.native_read_ns[1], pending.database_read_ns[0])
            precommit = []
            with Session(self.engine) as writer:
                event.listen(writer, "before_commit", lambda _: precommit.append(observer.poll()), once=True)
                ingest_batch(writer, source)
            self.assertEqual(len(precommit), 1)
            self.assertEqual(precommit[0].committed, ())
            (proof,) = observer.poll().committed
            self.assertEqual(proof.line.flow, flow_identity(FIRST))
            self.assertGreaterEqual(proof.committed_read_end_ns, proof.line.first_complete_end_ns)
            self.assertEqual(
                proof.upper_bound_ns, proof.committed_read_end_ns - proof.line.last_incomplete_start_ns
            )
            self.assertEqual(observer.poll().committed, ())
            self.assertEqual(observer.finish(phase_start, monotonic_ns()), (proof,))

    def test_normal_load_failure_is_terminal_even_if_extra_native_record_is_uncommitted(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "conn.log"
            path.write_bytes(b"")
            source = Source("pilot-extra", path, "session", "development", "fixture", "synthetic")
            observer = NormalLoadObserver(
                self.engine, source.capture_id, path, expected_rows=1, max_delay_ns=5 * 10**9
            )
            observer.poll()
            start = monotonic_ns()
            path.write_bytes(FIRST)
            with Session(self.engine) as writer:
                ingest_batch(writer, source)
            self.assertEqual(len(observer.poll().committed), 1)
            with path.open("ab") as stream:
                stream.write(SECOND)
            with self.assertRaisesRegex(ValueError, "additional or partial native records"):
                observer.finish(start, monotonic_ns())
            with self.assertRaisesRegex(ValueError, "observation is closed"):
                observer.finish(start, monotonic_ns())

    def test_normal_load_census_rechecks_committed_provenance(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "conn.log"
            path.write_bytes(b"")
            source = Source("pilot-changed", path, "session", "development", "fixture", "synthetic")
            observer = NormalLoadObserver(
                self.engine, source.capture_id, path, expected_rows=1, max_delay_ns=5 * 10**9
            )
            observer.poll()
            start = monotonic_ns()
            path.write_bytes(FIRST)
            with Session(self.engine) as writer:
                ingest_batch(writer, source)
            self.assertEqual(len(observer.poll().committed), 1)
            with self.engine.begin() as writer:
                writer.execute(
                    update(ZeekFlow).where(ZeekFlow.capture_id == source.capture_id).values(source_offset=1)
                )
            with self.assertRaisesRegex(ValueError, "source differs"):
                observer.finish(start, monotonic_ns())

    @contextmanager
    def running_worker(self, source):
        stop = Event()
        with ThreadPoolExecutor(max_workers=1) as pool:
            worker = pool.submit(run_worker, self.engine, source, stop)
            try:
                yield
            finally:
                stop.set()
                worker.result(timeout=10)

    def wait_for(self, observe, predicate):
        deadline = monotonic_ns() + 10_000_000_000
        while monotonic_ns() < deadline:
            state, keys = observe()
            if state is not None and predicate(state):
                return state, keys, monotonic_ns()
            sleep(0.02)
        self.fail("Expected G37 state did not commit")

    @unittest.skipUnless(sys.platform.startswith("linux"), "G37 retained-generation regression targets Linux")
    def test_interrupted_handoff_keeps_committed_evidence_until_restart(self):
        with TemporaryDirectory() as folder:
            active = Path(folder) / "conn.log"
            retained = active.with_suffix(".log.1")
            missing = active.with_suffix(".pending")
            active.write_bytes(FIRST)
            source = Source("g37-test", active, "session", "development", "fixture", "synthetic")

            def process():
                with Session(self.engine) as db:
                    return ingest_batch(db, source)

            def observe():
                with Session(self.engine) as reader:
                    state = reader.get(ZeekStream, source.capture_id)
                    keys = set(reader.scalars(select(ZeekFlow.stream_key)))
                    return state, keys

            with self.running_worker(source):
                before, first_keys, _ = self.wait_for(observe, lambda state: state.byte_offset == len(FIRST))
            with active.open("ab") as stream:
                stream.write(SECOND)
            info = active.stat()
            archive_bytes = active.read_bytes()
            archive_identity = f"{info.st_dev:x}:{info.st_ino:x}"
            active.rename(missing)
            third = FIRST.replace(b"123456789", b"123456791")
            active.write_bytes(FIRST + third[:-1])
            process()
            blocked, keys = observe()
            self.assertEqual(blocked.last_error, "rotated_file_missing")
            self.assertEqual(
                (blocked.file_identity, blocked.byte_offset, keys),
                (before.file_identity, before.byte_offset, first_keys),
            )

            missing.rename(retained)
            with Session(self.engine) as db:

                def interrupt(_):
                    raise RuntimeError("worker stopped before commit")

                event.listen(db, "before_commit", interrupt, once=True)
                with self.assertRaisesRegex(RuntimeError, "worker stopped"):
                    ingest_batch(db, source)
            unchanged, keys = observe()
            self.assertEqual(
                (unchanged.byte_offset, unchanged.last_drained_file, keys),
                (blocked.byte_offset, blocked.last_drained_file, first_keys),
            )

            restarted = monotonic_ns()
            with self.running_worker(source):
                _, _, heartbeat = self.wait_for(
                    observe, lambda state: state.heartbeat_at > unchanged.heartbeat_at
                )
                partial, keys, acknowledged = self.wait_for(observe, lambda state: state.duplicate_rows == 1)
                self.assertLessEqual(restarted, heartbeat)
                self.assertLessEqual(heartbeat, acknowledged)
                self.assertEqual(
                    (partial.last_drained_file, partial.byte_offset), (archive_identity, len(FIRST))
                )
                self.assertGreater(partial.last_success_at, before.last_success_at)
                self.assertEqual(keys, {flow_identity(raw).stream_key for raw in (FIRST, SECOND)})
                self.assertEqual(retained.read_bytes(), archive_bytes)
                self.assertEqual(retained.stat().st_ino, info.st_ino)
                last_incomplete = monotonic_ns()
                self.assertFalse(active.read_bytes().endswith(b"\n"))
                with active.open("ab") as stream:
                    stream.write(b"\n")
                self.assertTrue(active.read_bytes().endswith(b"\n"))
                complete = monotonic_ns()
                finished, keys, committed = self.wait_for(
                    observe,
                    lambda state: state.byte_offset == active.stat().st_size,
                )
                bound = persistence_upper_bound_ns(last_incomplete, complete, committed)
                self.assertGreaterEqual(bound, complete - last_incomplete)
            self.assertEqual((finished.byte_offset, finished.backlog_bytes), (active.stat().st_size, 0))
            self.assertEqual(keys, {flow_identity(raw).stream_key for raw in (FIRST, SECOND, third)})

    def test_one_row_per_source_and_precise_key(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "conn.log"
            path.write_bytes(FIRST + SECOND + FIRST)
            for source_id in ("g37-synthetic-a", "g37-synthetic-b"):
                source = Source(source_id, path, source_id, "development", "fixture", "synthetic")
                with Session(self.engine) as db:
                    ingest_batch(db, source)
            expected = {
                (source_id, identity.stream_key, identity.timestamp_ns, "unknown")
                for source_id in ("g37-synthetic-a", "g37-synthetic-b")
                for identity in map(flow_identity, (FIRST, SECOND))
            }
            with Session(self.engine) as reader:
                flows = reader.execute(
                    select(
                        ZeekFlow.capture_id,
                        ZeekFlow.stream_key,
                        ZeekFlow.timestamp_ns,
                        ZeekFlow.ground_truth,
                    )
                ).all()
                states = reader.scalars(select(ZeekStream)).all()
            self.assertCountEqual(flows, expected)
            self.assertEqual(len(states), 2)
            for state in states:
                self.assertEqual((state.byte_offset, state.duplicate_rows), (path.stat().st_size, 1))
