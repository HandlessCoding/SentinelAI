"""Prove the two closed-to-traffic G37 log generations before worker restart."""

import os
import stat
from collections.abc import Set
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from verification.g37 import MAX_NATIVE_LINE_BYTES, FlowIdentity, flow_identity, open_native_log_descriptor

RECOVERY_ROWS_PER_GENERATION = 3
MAX_ACTIVE_BYTES = RECOVERY_ROWS_PER_GENERATION * MAX_NATIVE_LINE_BYTES
MAX_RETAINED_BYTES = 2 * MAX_ACTIVE_BYTES


@dataclass(frozen=True)
class RecoveryLine:
    flow: FlowIdentity
    start_offset: int
    end_offset: int


@dataclass(frozen=True)
class RecoveryGeneration:
    file_identity: tuple[int, int]
    byte_count: int
    modified_ns: int
    sha256: str
    unread: tuple[RecoveryLine, ...]


@dataclass(frozen=True)
class RecoveryBacklog:
    retained: RecoveryGeneration
    active: RecoveryGeneration

    @property
    def unread_bytes(self) -> int:
        return sum(
            line.end_offset - line.start_offset
            for generation in (self.retained, self.active)
            for line in generation.unread
        )


def _file_signature(info: os.stat_result) -> tuple[int, int, int, int, int]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, stat.S_IFMT(info.st_mode)


def _read_generation(path: Path, *, start_offset: int, max_bytes: int) -> RecoveryGeneration:
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or not before.st_ino:
        raise ValueError("Recovery requires an identifiable regular log generation")
    if before.st_size > max_bytes:
        raise ValueError("Recovery log exceeded the pinned fixture size limit")
    signature = _file_signature(before)
    with open(path, "rb", opener=open_native_log_descriptor) as log:
        if _file_signature(os.fstat(log.fileno())) != signature:
            raise ValueError("Recovery log generation changed while opening")
        data = log.read(max_bytes + 1)
        if len(data) != before.st_size or _file_signature(os.fstat(log.fileno())) != signature:
            raise ValueError("Recovery log generation changed while reading")
    if _file_signature(path.lstat()) != signature:
        raise ValueError("Recovery log generation changed while reading")

    if not 0 <= start_offset < len(data) or (start_offset and data[start_offset - 1] != 10):
        raise ValueError("Recovery checkpoint is outside a complete-line boundary")
    *records, partial = data[start_offset:].split(b"\n")
    if partial or len(records) != RECOVERY_ROWS_PER_GENERATION:
        raise ValueError("Recovery requires exactly three unread complete lines in each generation")
    unread = []
    offset = start_offset
    for record in records:
        native = record + b"\n"
        end = offset + len(native)
        unread.append(RecoveryLine(flow_identity(native), offset, end))
        offset = end
    return RecoveryGeneration(
        (before.st_dev, before.st_ino), len(data), before.st_mtime_ns, sha256(data).hexdigest(), tuple(unread)
    )


def _confirm_named_generation(path: Path, generation: RecoveryGeneration) -> None:
    expected = (*generation.file_identity, generation.byte_count, generation.modified_ns, stat.S_IFREG)
    if _file_signature(path.lstat()) != expected:
        raise ValueError("Recovery log changed while observing the other generation")


def capture_recovery_backlog(
    active: Path, drained_identity: tuple[int, int], drained_offset: int, *, prior_keys: Set[str]
) -> RecoveryBacklog:
    """Read exactly three complete, previously unseen records from each pinned generation."""
    retained_path = active.with_name(active.name + ".1")
    retained = _read_generation(retained_path, start_offset=drained_offset, max_bytes=MAX_RETAINED_BYTES)
    current = _read_generation(active, start_offset=0, max_bytes=MAX_ACTIVE_BYTES)
    if retained.file_identity != drained_identity or current.file_identity == drained_identity:
        raise ValueError("Recovery logs do not retain the drained inode under the expected name")
    keys = {line.flow.stream_key for generation in (retained, current) for line in generation.unread}
    if len(keys) != 2 * RECOVERY_ROWS_PER_GENERATION or not keys.isdisjoint(prior_keys):
        raise ValueError("Recovery contains duplicate or previously committed flow keys")
    _confirm_named_generation(active, current)
    _confirm_named_generation(retained_path, retained)
    return RecoveryBacklog(retained, current)


def verify_recovery_files(active: Path, backlog: RecoveryBacklog) -> None:
    """Check retained and active bytes again before moving either piece of evidence."""
    retained_path = active.with_name(active.name + ".1")
    retained = _read_generation(
        retained_path,
        start_offset=backlog.retained.unread[0].start_offset,
        max_bytes=MAX_RETAINED_BYTES,
    )
    current = _read_generation(active, start_offset=0, max_bytes=MAX_ACTIVE_BYTES)
    if (retained, current) != (backlog.retained, backlog.active):
        raise ValueError("Recovery log evidence changed after the restart request")
    _confirm_named_generation(active, current)
    _confirm_named_generation(retained_path, retained)
