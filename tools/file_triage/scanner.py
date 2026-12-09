"""Static evidence adapters for the three exact approved harmless fixtures."""

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal

from tools.file_triage.fixtures import TRACKED_SYMBOLS, UNKNOWN_FIXTURE, Symbol, approved_fixture

ROOT = Path(__file__).resolve().parent
Status = Literal["complete", "unavailable", "failed"]
Tool = Literal["capa", "Ghidra"]


@dataclass(frozen=True)
class CheckResult:
    tool: Tool
    status: Status
    detail: str
    symbols: tuple[Symbol, ...] = ()


def _configured_tool(variable: str) -> Path | None:
    raw = os.environ.get(variable)
    if not raw:
        return None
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


def _capa_symbols(output: str) -> tuple[Symbol, ...]:
    payload = json.loads(output)
    rules = payload.get("rules") if isinstance(payload, dict) else None
    known = {f"fixture imports {symbol}": symbol for symbol in TRACKED_SYMBOLS}
    if not isinstance(rules, dict) or not rules.keys() <= known.keys():
        raise ValueError("Unexpected capa rule set")
    observed = set()
    for name, value in rules.items():
        if not isinstance(value, dict) or not isinstance(value.get("matches"), list) or not value["matches"]:
            raise ValueError("Unexpected capa match")
        observed.add(known[name])
    return tuple(symbol for symbol in TRACKED_SYMBOLS if symbol in observed)


def _ghidra_symbols(output: str) -> tuple[Symbol, ...]:
    lines = output.splitlines()
    if len(lines) != len(TRACKED_SYMBOLS):
        raise ValueError("Incomplete Ghidra report")
    observed = []
    for symbol, line in zip(TRACKED_SYMBOLS, lines, strict=True):
        if line == f"{symbol}=true":
            observed.append(symbol)
        elif line != f"{symbol}=false":
            raise ValueError("Unexpected Ghidra report")
    return tuple(observed)


def _inspect_capa(sample: Path, work: Path) -> CheckResult:
    tool = _configured_tool("SENTINEL_TRIAGE_CAPA")
    if not tool:
        return CheckResult("capa", "unavailable", "capa is not configured in this lab.")
    try:
        output = _run(tool, "-j", "-q", "-r", str(ROOT / "rules"), str(sample), cwd=work, timeout=30)
        symbols = _capa_symbols(output)
    except (OSError, subprocess.SubprocessError, ValueError):
        return CheckResult("capa", "failed", "Rule check did not finish or returned an invalid result.")
    return CheckResult("capa", "complete", "Fixture import rules checked.", symbols)


def _inspect_ghidra(sample: Path, work: Path) -> CheckResult:
    tool = _configured_tool("SENTINEL_TRIAGE_GHIDRA")
    if not tool:
        return CheckResult("Ghidra", "unavailable", "Ghidra is not configured in this lab.")
    report = work / "evidence.txt"
    try:
        # The PE loader has already recorded external imports before auto-analysis.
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
            "-noanalysis",
            "-deleteProject",
            cwd=work,
            timeout=90,
        )
        symbols = _ghidra_symbols(report.read_text(encoding="utf-8"))
    except (OSError, subprocess.SubprocessError, ValueError):
        return CheckResult("Ghidra", "failed", "Static import check did not finish or returned no evidence.")
    return CheckResult("Ghidra", "complete", "Tracked external symbols checked.", symbols)


def inspect_fixture(data: bytes) -> list[CheckResult]:
    if not approved_fixture(data):
        raise ValueError(UNKNOWN_FIXTURE)
    with TemporaryDirectory(prefix="sentinelai-file-triage-") as directory:
        work = Path(directory)
        sample = work / "fixture.exe"
        sample.write_bytes(data)
        return [_inspect_capa(sample, work), _inspect_ghidra(sample, work)]
