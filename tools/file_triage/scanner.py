"""Static evidence adapters for the one approved harmless fixture."""

import json
import os
import subprocess
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal

ROOT = Path(__file__).resolve().parent
RULE = "fixture imports GetTickCount"
FIXTURE_SHA256 = "9fabaf0ff153d099108cd7eb7ef206289c01d34ea72dfa6c5db412c705cee76f"
EVIDENCE_MARKER = "SENTINEL_EVIDENCE:"
Status = Literal["complete", "unavailable", "failed"]


@dataclass(frozen=True)
class CheckResult:
    tool: str
    status: Status
    detail: str


def _configured_tool(variable: str) -> Path | None:
    raw = os.environ.get(variable)
    if raw:
        path = Path(raw).expanduser()
        if path.is_absolute() and path.is_file() and path.suffix.lower() not in {".bat", ".cmd"}:
            return path
    return None


def _run(tool: Path, *args: str, cwd: Path, timeout: int) -> str:
    result = subprocess.run(
        [str(tool), *args],
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=True,
    )
    return result.stdout


def _inspect_capa(sample: Path, work: Path) -> CheckResult:
    tool = _configured_tool("SENTINEL_TRIAGE_CAPA")
    if not tool:
        return CheckResult("capa", "unavailable", "Set SENTINEL_TRIAGE_CAPA to the local capa executable.")
    try:
        output = _run(tool, "-j", "-q", "-r", str(ROOT / "rules"), str(sample), cwd=work, timeout=30)
        payload = json.loads(output)
        rules = payload.get("rules") if isinstance(payload, dict) else None
        if not isinstance(rules, dict):
            raise ValueError("Unexpected capa result")
        match = rules.get(RULE)
        if match is not None and (not isinstance(match, dict) or not match.get("matches")):
            raise ValueError("Unexpected capa match")
    except (OSError, subprocess.SubprocessError, ValueError):
        return CheckResult("capa", "failed", "Rule check did not finish or returned an invalid result.")
    if match is not None:
        return CheckResult("capa", "complete", f"Rule finding: {RULE}.")
    return CheckResult("capa", "complete", "The fixture import rule did not match.")


def _inspect_ghidra(sample: Path, work: Path) -> CheckResult:
    tool = _configured_tool("SENTINEL_TRIAGE_GHIDRA")
    if not tool:
        return CheckResult("Ghidra", "unavailable", "Set SENTINEL_TRIAGE_GHIDRA to Linux analyzeHeadless.")
    report = work / "evidence.txt"
    try:
        _run(
            tool,
            str(work),
            "triage",
            "-import",
            str(sample),
            "-scriptPath",
            str(ROOT / "ghidra"),
            "-postScript",
            "FixtureImportEvidence.java",
            str(report),
            "-analysisTimeoutPerFile",
            "60",
            "-deleteProject",
            cwd=work,
            timeout=90,
        )
        evidence = report.read_text(encoding="utf-8").strip()
        if evidence not in {EVIDENCE_MARKER + "present", EVIDENCE_MARKER + "absent"}:
            raise ValueError("Unexpected Ghidra evidence")
    except (OSError, subprocess.SubprocessError, ValueError):
        return CheckResult("Ghidra", "failed", "Static import check did not finish or returned no evidence.")
    if evidence.endswith(":present"):
        return CheckResult(
            "Ghidra", "complete", "Observed external symbol GetTickCount. A symbol is not proof it ran."
        )
    return CheckResult("Ghidra", "complete", "GetTickCount was not found among external symbols.")


def is_approved_fixture(data: bytes | bytearray) -> bool:
    return sha256(data).hexdigest() == FIXTURE_SHA256


def inspect_fixture(data: bytes) -> list[CheckResult]:
    if not is_approved_fixture(data):
        raise ValueError("Only the supplied clock fixture is accepted.")
    with TemporaryDirectory(prefix="sentinelai-file-triage-") as directory:
        work = Path(directory)
        sample = work / "fixture.exe"
        sample.write_bytes(data)
        return [_inspect_capa(sample, work), _inspect_ghidra(sample, work)]
