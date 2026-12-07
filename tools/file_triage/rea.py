"""Validate a fake local reporter's evidence selections, never its prose."""

from collections.abc import Callable
from typing import TypedDict


class Observation(TypedDict):
    id: str
    text: str


class Inference(TypedDict):
    text: str
    references: list[str]


FixtureReporter = Callable[[tuple[Observation, ...]], object]


def validate_selection(proposal: object, inferred: list[Inference]) -> list[Inference] | None:
    if not isinstance(proposal, list) or len(proposal) > len(inferred):
        return None
    allowed = {tuple(item["references"]): item for item in inferred}
    selected = {}
    for references in proposal:
        if not isinstance(references, list) or not 1 <= len(references) <= 2:
            return None
        if any(type(reference) is not str or len(reference) > 64 for reference in references):
            return None
        key = tuple(references)
        if key not in allowed or key in selected:
            return None
        selected[key] = allowed[key]
    return list(selected.values())


def select_findings(
    reporter: FixtureReporter, observed: list[Observation], inferred: list[Inference]
) -> list[Inference] | None:
    # Copy evidence before handing it to the fake; it cannot amend the local report.
    try:
        proposal = reporter(tuple(item.copy() for item in observed))
    except Exception:
        return None
    return validate_selection(proposal, inferred)
