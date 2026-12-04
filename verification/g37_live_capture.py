"""Own both collectors and validate the independent G37 packet evidence."""

import socket
import sys
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from ml.lab_benign import Recorder
from ml.lab_benign_audit import capture_stats, review
from ml.lab_registry import digest, read_object
from ml.lab_zeek import Flow, read_flows, run_zeek
from verification.g37_capture import (
    CaptureDrops,
    read_interface_rx_dropped,
    read_zeek_source_drops,
    verify_capture_drops,
    verify_packet_matches,
)
from verification.g37_fixture import PilotFixture
from verification.g37_native_zeek import native_zeek_process

# Ubuntu amd64 UAPI. Python 3.12 does not expose this socket option.
_LINUX_SO_TIMESTAMPNS = 35


@contextmanager
def _early_receive_timestamps() -> Iterator[None]:
    """Keep kernel ingress timestamping active for both independent capture sockets."""
    if sys.platform != "linux":
        raise RuntimeError("G37 live capture requires Linux receive timestamps")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as timestamp_socket:
        timestamp_socket.bind(("127.0.0.1", 0))
        # Linux enables early receive timestamps for all ingress while this socket is open.
        timestamp_socket.setsockopt(socket.SOL_SOCKET, _LINUX_SO_TIMESTAMPNS, 1)
        yield


@dataclass
class LiveCapture:
    workspace: Path
    recorder: Recorder
    zeek_pid: int
    started_utc: str
    stopped_utc: str | None = None
    drops: CaptureDrops | None = None
    receive_start: int | None = None
    receive_end: int | None = None


@contextmanager
def capture_live_window(
    root: Path,
    label: str,
    *,
    version: str,
    rotation_seconds: int,
    require_isolation: Callable[[], None],
    reader_gid: int | None = None,
    rotation_at: datetime | None = None,
) -> Iterator[LiveCapture]:
    """Admit a phase only after both collectors are ready and always stop owned collectors."""
    if label not in {"baseline", "combined"}:
        raise ValueError("Unexpected G37 capture label")
    workspace = root / f"{label}-native"
    for directory in ("raw", "evidence"):
        (root / directory).mkdir(mode=0o700, parents=True, exist_ok=True)
    require_isolation()
    receive_start = read_interface_rx_dropped()
    with (
        _early_receive_timestamps(),
        native_zeek_process(
            workspace,
            version=version,
            rotation_seconds=rotation_seconds,
            require_isolation=require_isolation,
            reader_gid=reader_gid,
            rotation_at=rotation_at,
        ) as zeek,
    ):
        require_isolation()
        recorder = Recorder(root, label)
        capture = LiveCapture(workspace, recorder, zeek.pid, recorder.start, receive_start=receive_start)
        try:
            require_isolation()
            yield capture
            require_isolation()
            if recorder.process.poll() is not None:
                raise ValueError("Independent recorder exited before the pilot window ended")
        finally:
            primary = sys.exception()
            try:
                capture.stopped_utc = recorder.stop()
            except Exception as cleanup:
                if primary is None:
                    raise
                primary.add_note(f"Independent recorder cleanup failed: {cleanup}")
            finally:
                try:
                    capture.receive_end = read_interface_rx_dropped()
                except Exception as cleanup:
                    if primary is None:
                        raise
                    primary.add_note(f"Ending interface counter was unavailable: {cleanup}")
    require_isolation()
    capture.drops = verify_capture_drops(
        receive_start,
        capture.receive_end,
        recorder.stats.read_text(encoding="utf-8"),
        zeek_source_drops=read_zeek_source_drops(
            (workspace / "zeek-diagnostics.txt").read_text(encoding="utf-8")
        ),
    )


def validate_recording(
    root: Path, capture: LiveCapture, native: Iterable[Flow], *, expected_flows: int
) -> dict:
    """Decode the independent PCAP offline and reconcile its tuples and packet counts."""
    if capture.stopped_utc is None or capture.drops is None:
        raise ValueError("Capture was not cleanly finalized with drop evidence")
    label = capture.recorder.path.stem
    archive = run_zeek(root, f"raw/{label}.pcap", f"{label}-packet-replay", "/opt/zeek/bin/zeek")
    replay = archive / "conn.log"
    receipt = read_object(archive / "run.json")
    decoded = read_flows(replay, receipt["conn_sha256"], max_bytes=1024**2)
    packets = verify_packet_matches(native, decoded, expected_flows=expected_flows)
    stats = capture_stats(capture.recorder.stats)
    if packets != stats["captured"] or not 0 < packets < 10_000:
        raise ValueError("Independent recorder coverage differs from matched native packet counts")
    if digest(capture.recorder.path, pcap=True) != receipt["pcap_sha256"]:
        raise ValueError("Independent packet capture changed after replay")
    return {
        "pcap_sha256": receipt["pcap_sha256"],
        "decoded_log_sha256": receipt["conn_sha256"],
        "matched_flows": expected_flows,
        "matched_packets": packets,
    }


def validate_fixture_receipts(
    capture: LiveCapture, fixture: PilotFixture, captures: tuple[str, ...], native: Iterable[Flow]
) -> list[dict]:
    """Bind native flows to admitted phase windows and the receipts from both guests."""
    receipts = [fixture.result(name) for name in captures]
    if not receipts or capture.stopped_utc is None or any(receipt is None for receipt in receipts):
        raise ValueError("No complete fixture receipt for every captured phase")
    if receipts[0].started_utc < capture.started_utc:
        raise ValueError("A fixture began before the packet recorder")
    remaining = list(native)
    matched = []
    for index, name in enumerate(captures):
        receipt = receipts[index]
        end = receipts[index + 1].started_utc if index + 1 < len(receipts) else capture.stopped_utc
        endpoints = {tuple(event["endpoints"]) for event in receipt.service_events}
        observed = [flow for flow in remaining if flow.endpoints in endpoints]
        remaining = [flow for flow in remaining if flow.endpoints not in endpoints]
        _, groups = fixture.sessions[name]
        sensor = {
            "capture_id": name,
            "isolation": fixture.isolation,
            "start": receipt.started_utc,
            "end": end,
            "scenario": receipt.spec,
            "events": receipt.service_events,
        }
        review(receipt.spec, groups, receipt.client, sensor, observed)
        matched.append({"sensor": sensor, "client": receipt.client, "matched_flows": len(observed)})
    if remaining:
        raise ValueError("Native capture contains flows with no matching fixture receipt")
    return matched
