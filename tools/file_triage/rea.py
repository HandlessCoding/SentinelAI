"""Select and validate local reporter findings by exact evidence IDs."""

from collections.abc import Callable
from typing import TypedDict

from tools.file_triage.fixtures import TRACKED_SYMBOLS


class Observation(TypedDict):
    id: str
    text: str


class Inference(TypedDict):
    text: str
    references: list[str]


FixtureReporter = Callable[[tuple[str, ...]], object]


def corroborated_findings(evidence_ids: tuple[str, ...]) -> list[list[str]]:
    """Highlight the tracked symbols supported by both static tools."""
    available = frozenset(evidence_ids)
    groups = [[f"capa:{symbol}", f"ghidra:{symbol}"] for symbol in TRACKED_SYMBOLS]
    return [group for group in groups if available.issuperset(group)]


def validate_selection(proposal: object, inferred: list[Inference]) -> list[Inference] | None:
    if type(proposal) is not list or len(proposal) > len(inferred):
        return None
    allowed = {frozenset(item["references"]): item for item in inferred}
    selected = {}
    for references in proposal:
        if type(references) is not list or not 1 <= len(references) <= 2:
            return None
        if any(type(reference) is not str or len(reference) > 64 for reference in references):
            return None
        key = frozenset(references)
        if len(key) != len(references) or key not in allowed or key in selected:
            return None
        selected[key] = allowed[key]
    return list(selected.values())


def select_findings(
    reporter: FixtureReporter, observed: list[Observation], inferred: list[Inference]
) -> list[Inference] | None:
    # Only immutable IDs reach the reporter, never file bytes or observation text.
    try:
        proposal = reporter(tuple(item["id"] for item in observed))
    except Exception:
        return None
    return validate_selection(proposal, inferred)
