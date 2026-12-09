"""Deterministic analyst report from bounded, typed findings only."""

from dataclasses import asdict

from tools.file_triage.fixtures import TRACKED_SYMBOLS
from tools.file_triage.rea import FixtureReporter, Inference, Observation, select_findings
from tools.file_triage.scanner import CheckResult

LIMIT = "Static evidence does not prove execution, intent, or that a file is safe."


def _outcome(check: CheckResult) -> str:
    if check.status != "complete":
        return check.status
    return "match" if check.symbols else "no_match"


def build_report(fixture: str, checks: list[CheckResult], reporter: FixtureReporter | None = None) -> dict:
    observed: list[Observation] = []
    inferred: list[Inference] = []
    for symbol in TRACKED_SYMBOLS:
        refs = []
        for check in checks:
            if check.status != "complete" or symbol not in check.symbols:
                continue
            reference = f"{check.tool.lower()}:{symbol}"
            text = (
                f"capa matched the fixture import rule for {symbol}."
                if check.tool == "capa"
                else f"Ghidra listed {symbol} as an external symbol."
            )
            observed.append({"id": reference, "text": text})
            refs.append(reference)
        if refs:
            basis = (
                "Both tools found supporting static evidence"
                if len(refs) == 2
                else "Only one tool reported supporting evidence"
            )
            inferred.append({"text": f"The fixture may call {symbol}. {basis}.", "references": refs})
    unverified = [LIMIT, "No match refers only to the two tracked imports."]
    unverified.extend(
        f"{check.tool} did not complete; its evidence is unknown."
        for check in checks
        if check.status != "complete"
    )
    rea, selected = _reporter_result(reporter, observed, inferred)
    return {
        "fixture": fixture,
        "checks": [asdict(check) | {"outcome": _outcome(check)} for check in checks],
        "observed": observed,
        "inferred": inferred,
        "unverified": unverified,
        "limit": LIMIT,
        "rea": rea,
        "rea_findings": selected,
    }


def _reporter_result(
    reporter: FixtureReporter | None, observed: list[Observation], inferred: list[Inference]
) -> tuple[str, list[Inference]]:
    if reporter is None:
        return "Off: the local reporter is not enabled.", []
    selection = select_findings(reporter, observed, inferred)
    if selection is None:
        return "Local reporter rejected; static report remains available.", []
    if not selection:
        return "No findings selected. The built-in reporter highlights only findings supported by both tools.", []
    return "Validated local reporter findings.", selection
