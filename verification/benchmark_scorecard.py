"""Summarize observed per-network rates from already aggregated counts."""

from dataclasses import dataclass
from fractions import Fraction
from typing import Mapping, Sequence

RECALL_TARGET = Fraction(99, 100)
FALSE_POSITIVE_LIMIT = Fraction(1, 100)


@dataclass(frozen=True)
class Counts:
    """Binary outcomes on the adjudicated subset of one network."""

    true_positive: int
    false_negative: int
    false_positive: int
    true_negative: int

    def __post_init__(self) -> None:
        values = (self.true_positive, self.false_negative, self.false_positive, self.true_negative)
        if any(type(value) is not int or value < 0 for value in values):
            raise ValueError("Outcome counts must be nonnegative integers")


@dataclass(frozen=True)
class NetworkRates:
    network: str
    counts: Counts | None
    recall: Fraction | None
    false_positive_rate: Fraction | None
    status: str


@dataclass(frozen=True)
class Scorecard:
    networks: tuple[NetworkRates, ...]
    lowest_recall_networks: tuple[str, ...]
    highest_false_positive_networks: tuple[str, ...]
    all_observed_targets_met: bool


def rate(numerator: int, denominator: int) -> Fraction | None:
    return Fraction(numerator, denominator) if denominator else None


def summarize_network(network: str, counts: Counts | None) -> NetworkRates:
    if counts is None:
        return NetworkRates(network, None, None, None, "missing_network")
    recall = rate(counts.true_positive, counts.true_positive + counts.false_negative)
    false_positive_rate = rate(counts.false_positive, counts.false_positive + counts.true_negative)
    if recall is None or false_positive_rate is None:
        status = "missing_class"
    elif recall < RECALL_TARGET or false_positive_rate > FALSE_POSITIVE_LIMIT:
        status = "observed_target_missed"
    else:
        status = "observed_targets_met"
    return NetworkRates(network, counts, recall, false_positive_rate, status)


def summarize(expected_networks: Sequence[str], results: Mapping[str, Counts]) -> Scorecard:
    """Use a preregistered roster so absent networks cannot silently disappear."""
    expected = tuple(expected_networks)
    if not expected or any(not isinstance(name, str) or not name.strip() for name in expected):
        raise ValueError("Expected network roster must contain nonempty names")
    if len(set(expected)) != len(expected) or set(results).difference(expected):
        raise ValueError("Network roster contains duplicates or results contain unexpected networks")
    networks = tuple(summarize_network(name, results.get(name)) for name in expected)
    lowest = min((row.recall for row in networks if row.recall is not None), default=None)
    highest = max(
        (row.false_positive_rate for row in networks if row.false_positive_rate is not None), default=None
    )
    return Scorecard(
        networks,
        tuple(row.network for row in networks if lowest is not None and row.recall == lowest),
        tuple(row.network for row in networks if highest is not None and row.false_positive_rate == highest),
        all(row.status == "observed_targets_met" for row in networks),
    )
