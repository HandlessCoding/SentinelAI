"""Observe the committed checkpoint and flow rows during the G37 restart."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from time import monotonic_ns, sleep

from sqlalchemy import select
from sqlalchemy.engine import Engine

from backend.models import ZeekFlow, ZeekStream
from verification.g37_persistence import PersistenceObservation
from verification.g37_recovery import RecoveryBacklog, capture_recovery_backlog, verify_recovery_files


@dataclass(frozen=True)
class CommittedFlow:
    key: str
    timestamp_ns: int
    file_identity: str
    start_offset: int


@dataclass(frozen=True)
class RestartObservation:
    source_id: str
    started_ns: int
    completed_ns: int
    heartbeat_at: datetime
    last_success_at: datetime
    file_identity: str
    last_drained_file: str | None
    byte_offset: int
    rows_seen: int
    rejected_rows: int
    duplicate_rows: int
    backlog_bytes: int | None
    flows: frozenset[CommittedFlow]


def read_restart_observation(engine: Engine, source_id: str, *, maximum_rows: int) -> RestartObservation:
    """Use one independent snapshot for the worker checkpoint and persisted rows."""
    if not source_id or maximum_rows <= 0:
        raise ValueError("Restart observation requires a source and row bound")
    state_query = select(
        ZeekStream.heartbeat_at,
        ZeekStream.last_success_at,
        ZeekStream.file_identity,
        ZeekStream.last_drained_file,
        ZeekStream.byte_offset,
        ZeekStream.rows_seen,
        ZeekStream.rejected_rows,
        ZeekStream.duplicate_rows,
        ZeekStream.backlog_bytes,
    ).where(ZeekStream.capture_id == source_id)
    flow_query = (
        select(ZeekFlow.stream_key, ZeekFlow.timestamp_ns, ZeekFlow.source_file, ZeekFlow.source_offset)
        .where(ZeekFlow.capture_id == source_id)
        .limit(maximum_rows + 1)
    )
    with engine.begin() as connection:
        connection.exec_driver_sql("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        connection.exec_driver_sql("SET LOCAL statement_timeout = '1s'")
        started_ns = monotonic_ns()
        state = connection.execute(state_query).one()
        rows = connection.execute(flow_query).all()
        observed = monotonic_ns()
    if state.heartbeat_at is None or state.last_success_at is None or state.file_identity is None:
        raise ValueError("Restart observation requires an initialized committed source")
    if len(rows) > maximum_rows or any(
        row.stream_key is None or row.source_file is None or row.source_offset is None for row in rows
    ):
        raise ValueError("Unexpected row scope or missing committed flow provenance during restart")
    flows = frozenset(CommittedFlow(*row) for row in rows)
    if len(flows) != len(rows):
        raise ValueError("Duplicate committed flow evidence during restart")
    return RestartObservation(source_id, started_ns, observed, *state, flows)


@dataclass(frozen=True)
class RestartResult:
    heartbeat_ns: int
    drained_ns: int
    final: RestartObservation


def _identity(identity: tuple[int, int]) -> str:
    return f"{identity[0]:x}:{identity[1]:x}"


class RestartObserver:
    """Match separately witnessed heartbeat and backlog deadlines after the restart request."""

    def __init__(
        self,
        before: RestartObservation,
        backlog: RecoveryBacklog,
        requested_ns: int,
        *,
        worker_stopped_ns: int,
        normal: tuple[PersistenceObservation, ...],
        heartbeat_limit_ns: int,
        drain_limit_ns: int,
    ):
        self._retained = _identity(backlog.retained.file_identity)
        self._active = _identity(backlog.active.file_identity)
        new_flows = frozenset(
            CommittedFlow(
                line.flow.stream_key,
                line.flow.timestamp_ns,
                _identity(generation.file_identity),
                line.start_offset,
            )
            for generation in (backlog.retained, backlog.active)
            for line in generation.unread
        )
        normal_flows = frozenset(
            CommittedFlow(
                item.line.flow.stream_key,
                item.line.flow.timestamp_ns,
                _identity(item.line.file_identity),
                item.line.start_offset,
            )
            for item in normal
        )
        if (
            not 0 <= worker_stopped_ns <= before.started_ns <= before.completed_ns <= requested_ns
            or before.file_identity != self._retained
            or before.byte_offset != backlog.retained.unread[0].start_offset
            or before.backlog_bytes != 0
            or before.rejected_rows != 0
            or before.duplicate_rows != 0
            or before.rows_seen != 3
            or len(normal) != 3
            or len(normal_flows) != 3
            or len(new_flows) != 6
            or before.flows != normal_flows
            or any(item.source_id != before.source_id for item in normal)
            or any(item.line.file_identity != backlog.retained.file_identity for item in normal)
            or before.byte_offset != max(item.line.end_offset for item in normal)
            or {flow.key for flow in new_flows} & {flow.key for flow in before.flows}
            or not 0 < heartbeat_limit_ns <= drain_limit_ns
        ):
            raise ValueError("Restart requires a drained, clean checkpoint and independent unread backlog")
        self._before = before
        self._heartbeat_deadline = requested_ns + heartbeat_limit_ns
        self._drain_deadline = requested_ns + drain_limit_ns
        self._expected_flows = before.flows | new_flows
        self._final_offset = backlog.active.byte_count
        self._heartbeat_ns: int | None = None
        self._latest_ns = requested_ns
        self._closed = False

    def check(self, current: RestartObservation) -> RestartResult | None:
        if self._closed:
            raise ValueError("Restart observation is closed")
        try:
            return self._check(current)
        except ValueError:
            self._closed = True
            raise

    def _check(self, current: RestartObservation) -> RestartResult | None:
        before = self._before
        if not self._latest_ns <= current.started_ns <= current.completed_ns:
            raise ValueError("Restart observations are out of order")
        self._latest_ns = current.completed_ns
        if (
            current.source_id != before.source_id
            or current.rejected_rows != before.rejected_rows
            or current.duplicate_rows != before.duplicate_rows
            or not before.flows <= current.flows <= self._expected_flows
            or current.rows_seen != len(current.flows)
        ):
            raise ValueError("Unexpected committed counters or provenance during restart")
        if self._heartbeat_ns is None:
            if current.completed_ns > self._heartbeat_deadline:
                raise ValueError(
                    "Restart did not demonstrate committed heartbeat and progress within its bound"
                )
            if (
                current.heartbeat_at > before.heartbeat_at
                and current.last_success_at > before.last_success_at
            ):
                self._heartbeat_ns = current.completed_ns
        if current.completed_ns > self._drain_deadline:
            raise ValueError("Restart backlog was not fully observed within its bound")
        if (
            self._heartbeat_ns is not None
            and current.flows == self._expected_flows
            and current.rows_seen == len(self._expected_flows)
            and current.last_drained_file == self._retained
            and current.file_identity == self._active
            and current.byte_offset == self._final_offset
            and current.backlog_bytes == 0
        ):
            self._closed = True
            return RestartResult(self._heartbeat_ns, current.completed_ns, current)
        return None


def observe_timed_restart(
    engine: Engine,
    source_id: str,
    active_log: Path,
    normal: tuple[PersistenceObservation, ...],
    measurement: Mapping[str, int],
    *,
    worker_stopped_ns: int,
    require_isolation: Callable[[], None],
    request_restart: Callable[[], None],
    record_backlog: Callable[[RecoveryBacklog], None],
    record_observation: Callable[[RestartObservation], None],
) -> RestartResult:
    """Prove the backlog before issuing one restart and poll independently until it drains."""
    if len(normal) != 3:
        raise ValueError("Timed restart requires three independent normal-load observations")
    poll_ns = measurement["poll_ms"] * 10**6
    if poll_ns <= 0:
        raise ValueError("A positive restart polling interval is required")
    require_isolation()
    before = read_restart_observation(engine, source_id, maximum_rows=9)
    last_normal = max(normal, key=lambda evidence: evidence.line.end_offset)
    backlog = capture_recovery_backlog(
        active_log,
        last_normal.line.file_identity,
        last_normal.line.end_offset,
        prior_keys={evidence.line.flow.stream_key for evidence in normal},
    )
    record_backlog(backlog)
    record_observation(before)
    require_isolation()
    verify_recovery_files(active_log, backlog)
    requested_ns = monotonic_ns()
    observer = RestartObserver(
        before,
        backlog,
        requested_ns,
        worker_stopped_ns=worker_stopped_ns,
        normal=normal,
        heartbeat_limit_ns=measurement["heartbeat_within_seconds"] * 10**9,
        drain_limit_ns=measurement["recover_within_seconds"] * 10**9,
    )
    request_restart()
    while True:
        require_isolation()
        current = read_restart_observation(engine, source_id, maximum_rows=9)
        record_observation(current)
        if result := observer.check(current):
            verify_recovery_files(active_log, backlog)
            require_isolation()
            return result
        now_ns = monotonic_ns()
        delay_ns = requested_ns + ((now_ns - requested_ns) // poll_ns + 1) * poll_ns - now_ns
        if delay_ns > 0:
            sleep(delay_ns / 10**9)
