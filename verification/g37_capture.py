"""Verify packet drop counters for the bounded G37 capture."""

import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from ml.lab_benign import LAB_INTERFACE
from ml.lab_zeek import Flow

_TCPDUMP_DROPS = re.compile(r"^(\d+) packets? dropped by kernel$", re.MULTILINE)
_ZEEK_PACKET_SUMMARY = re.compile(
    r"\b\d+ packets received on interface (\S+), (\d+) \([^)]+\) dropped, "
    r"(\d+) \([^)]+\) not processed\s*$",
    re.MULTILINE,
)


@dataclass(frozen=True)
class CaptureDrops:
    interface_before: int
    interface_after: int
    recorder_kernel_drops: int
    zeek_source_drops: int | None


def read_interface_rx_dropped() -> int:
    """Read the receive-drop counter for the declared lab interface."""
    count = int(
        (Path("/sys/class/net") / LAB_INTERFACE / "statistics/rx_dropped").read_text(encoding="ascii")
    )
    if count < 0:
        raise ValueError("Invalid lab-interface receive-drop counter")
    return count


def read_zeek_source_drops(diagnostics: str) -> int | None:
    """Return the declared interface's drop count when Zeek exposed its final counters."""
    counters = _ZEEK_PACKET_SUMMARY.findall(diagnostics)
    if diagnostics.count("packets received on interface") != len(counters):
        raise ValueError("Could not verify Zeek packet-source statistics")
    if not counters:
        return None
    if len(counters) != 1 or counters[0][0] != LAB_INTERFACE:
        raise ValueError("Zeek packet-source statistics do not describe exactly the lab interface")
    _, dropped, not_processed = counters[0]
    if int(not_processed):
        raise ValueError("Zeek left packets unprocessed")
    return int(dropped)


def verify_capture_drops(
    before: int, after: int, recorder_summary: str, *, zeek_source_drops: int | None
) -> CaptureDrops:
    """Require zero observed drops and retain which counters were available."""
    values = _TCPDUMP_DROPS.findall(recorder_summary)
    if len(values) != 1:
        raise ValueError("Independent recorder did not provide exactly one kernel drop counter")
    recorder_drops = int(values[0])
    if before < 0 or after != before:
        raise ValueError("Lab-interface receive-drop counter changed or is invalid")
    if recorder_drops or zeek_source_drops not in (None, 0):
        raise ValueError("Packet drops were observed by the recorder or Zeek")
    return CaptureDrops(before, after, recorder_drops, zeek_source_drops)


def verify_packet_matches(native: Iterable[Flow], recorded: Iterable[Flow], *, expected_flows: int) -> int:
    """Match native Zeek connections to an offline decode of the independent recorder's PCAP."""
    by_tuple = {}
    for flow in native:
        key = (flow.features["proto"], *flow.endpoints)
        if key in by_tuple:
            raise ValueError("Native Zeek produced a duplicate flow tuple")
        by_tuple[key] = flow
        if len(by_tuple) > expected_flows:
            break
    if expected_flows <= 0 or len(by_tuple) != expected_flows:
        raise ValueError("Native Zeek did not produce the expected distinct flow tuples")
    packets = 0
    for decoded in recorded:
        key = (decoded.features["proto"], *decoded.endpoints)
        flow = by_tuple.pop(key, None)
        if flow is None or not flow.core_eligible or not decoded.core_eligible:
            raise ValueError("Recorded packet connection does not match a complete native Zeek tuple")
        # The independent PCAP may encode timestamps at microsecond precision.
        if (
            flow.timestamp_ns is None
            or decoded.timestamp_ns is None
            or (abs(flow.timestamp_ns - decoded.timestamp_ns) >= 1000)
        ):
            raise ValueError("Native and independently recorded first-packet times disagree")
        for key in ("orig_pkts", "resp_pkts"):
            count = flow.features[key]
            if count is None or count <= 0 or count != decoded.features[key]:
                raise ValueError("Native and independently recorded directional packet counts disagree")
            packets += count
    if by_tuple:
        raise ValueError("Native connections were absent from the independent packet recording")
    return packets
