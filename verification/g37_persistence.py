"""Read committed normal-load evidence independently of the G37 worker."""

from dataclasses import dataclass
from pathlib import Path
from time import monotonic_ns

from sqlalchemy import Row, Select, select
from sqlalchemy.engine import Engine

from backend.models import ZeekFlow
from verification.g37 import NativeLineObservation, NativeLineObserver, persistence_upper_bound_ns


@dataclass(frozen=True)
class PersistenceObservation:
    source_id: str
    line: NativeLineObservation
    committed_read_end_ns: int
    upper_bound_ns: int


@dataclass(frozen=True)
class PersistencePoll:
    native_read_ns: tuple[int, int]
    database_read_ns: tuple[int, int] | None
    committed: tuple[PersistenceObservation, ...] = ()


_SourceRow = tuple[str | None, int, str | None, int | None]


def _select_source_rows(source_id: str) -> Select[_SourceRow]:
    return select(
        ZeekFlow.stream_key,
        ZeekFlow.timestamp_ns,
        ZeekFlow.source_file,
        ZeekFlow.source_offset,
    ).where(ZeekFlow.capture_id == source_id)


def _matches_native(row: Row[_SourceRow], line: NativeLineObservation) -> bool:
    device, inode = line.file_identity
    return tuple(row) == (
        line.flow.stream_key,
        line.flow.timestamp_ns,
        f"{device:x}:{inode:x}",
        line.start_offset,
    )


class NormalLoadObserver:
    """Poll one isolated, initially empty source before timed recovery begins."""

    def __init__(self, engine: Engine, source_id: str, log: Path, *, expected_rows: int, max_delay_ns: int):
        if not source_id or expected_rows <= 0 or max_delay_ns <= 0:
            raise ValueError("Normal-load observation requires a source and positive bounds")
        self._engine = engine
        self._source_id = source_id
        self._file = NativeLineObserver(log)
        self._expected_rows = expected_rows
        self._max_delay_ns = max_delay_ns
        self._pending: dict[str, NativeLineObservation] = {}
        self._committed: dict[str, PersistenceObservation] = {}
        self._started = False
        self._closed = False

    def _read(self, statement: Select[_SourceRow]) -> tuple[list[Row[_SourceRow]], tuple[int, int]]:
        with self._engine.begin() as connection:
            connection.exec_driver_sql("SET TRANSACTION ISOLATION LEVEL READ COMMITTED READ ONLY")
            connection.exec_driver_sql("SET LOCAL statement_timeout = '1s'")
            started_ns = monotonic_ns()
            rows = connection.execute(statement).all()
            completed_ns = monotonic_ns()
        return list(rows), (started_ns, completed_ns)

    def poll(self) -> PersistencePoll:
        if self._closed:
            raise ValueError("Normal-load observation is closed")
        try:
            return self._poll()
        except Exception:
            self._closed = True
            raise

    def _poll(self) -> PersistencePoll:
        rows_query = _select_source_rows(self._source_id)
        database_read_ns = None
        if not self._started:
            rows, database_read_ns = self._read(rows_query.limit(1))
            if rows:
                raise ValueError("Normal-load source already contains committed rows")
            self._started = True

        for line in self._file.poll():
            key = line.flow.stream_key
            if key in self._pending or key in self._committed:
                raise ValueError("Duplicate native key during normal load")
            self._pending[key] = line
        if len(self._pending) + len(self._committed) > self._expected_rows:
            raise ValueError("Unexpected native rows during normal load")

        native_read_ns = self._file.last_read_window_ns
        assert native_read_ns is not None
        if not self._pending:
            return PersistencePoll(native_read_ns, database_read_ns)
        rows, database_read_ns = self._read(rows_query.where(ZeekFlow.stream_key.in_(tuple(self._pending))))
        completed_ns = database_read_ns[1]
        evidences = []
        for row in rows:
            key = row.stream_key
            line = self._pending[key]
            if not _matches_native(row, line):
                raise ValueError("Committed row differs from the native normal-load record")
            upper_bound = persistence_upper_bound_ns(
                line.last_incomplete_start_ns, line.first_complete_end_ns, completed_ns
            )
            if upper_bound > self._max_delay_ns:
                raise ValueError("Normal-load persistence exceeded its delay bound")
            evidence = PersistenceObservation(self._source_id, line, completed_ns, upper_bound)
            evidences.append(evidence)
            self._committed[key] = evidence
            del self._pending[key]
        return PersistencePoll(native_read_ns, database_read_ns, tuple(evidences))

    def finish(self, phase_start_ns: int, phase_end_ns: int) -> tuple[PersistenceObservation, ...]:
        """Close the observer and require exact committed coverage within the phase."""
        if self._closed:
            raise ValueError("Normal-load observation is closed")
        self._closed = True
        if self._file.poll() or self._file.has_incomplete_line:
            raise ValueError("Unexpected additional or partial native records at the normal-load boundary")
        if self._pending or len(self._committed) != self._expected_rows:
            raise ValueError("Missing committed normal-load evidence")
        if any(
            not phase_start_ns
            <= evidence.line.first_complete_end_ns
            <= evidence.committed_read_end_ns
            <= phase_end_ns
            for evidence in self._committed.values()
        ):
            raise ValueError("Committed evidence falls outside the normal-load phase")
        rows, _ = self._read(_select_source_rows(self._source_id).limit(self._expected_rows + 1))
        if len(rows) != self._expected_rows or any(
            row.stream_key not in self._committed
            or not _matches_native(row, self._committed[row.stream_key].line)
            for row in rows
        ):
            raise ValueError("Committed source differs from the observed normal-load rows")
        return tuple(sorted(self._committed.values(), key=lambda evidence: evidence.line.start_offset))
