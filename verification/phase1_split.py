"""Exact whole-network planning on externally reviewed aggregate receipts only.

A receipt attests rights, unique canonical events, labels, feature parity and
complete global link IDs. Never infer those claims from a file name or count.
This module cannot authorize fitting. It deliberately has no raw-data loader.
"""

import re
from collections import Counter, defaultdict
from dataclasses import dataclass

REQUIRED = frozenset(
    {"botnet", "infiltration", "ddos", "dos", "brute_force", "web", "interception", "reconnaissance"}
)
ROLES = ("train", "validation", "calibration", "evaluation")
# Registration is not evidence of clearance. The CSE campaign and pools
# containing it deliberately have no development ID.
PROJECTS = frozenset({"genis", "ton", "ait", "cesnet", "uwf", "ctu", "farm", "iot_sfc"})
MAX_PLANS = 1_000_000


@dataclass(frozen=True)
class Block:
    """One indivisible network. Role is fixed, free, or reserved."""

    project: str
    role: str
    links: frozenset[str]
    counts: dict[tuple[str, str], int]
    receipt: str


@dataclass(frozen=True)
class Proposal:
    rows: int
    roles: tuple[str, ...]


def _id(value: str) -> bool:
    return bool(re.fullmatch(r"[a-z0-9][a-z0-9_.-]*", value)) and value not in {
        "unknown",
        "none",
        "unverified",
    }


def _choices(block: Block) -> tuple[str, ...]:
    # Only canonical lineage IDs are valid. All exports share the same ID.
    if block.role != "reserved" and block.project not in PROJECTS:
        raise ValueError("Unknown or reserved project. Supply an independently reviewed parent ID.")
    if block.role not in (*ROLES, "free", "reserved"):
        raise ValueError("Invalid role")
    for kind in ("network", "capture", "device", "episode"):
        ids = [x.removeprefix(kind + "-") for x in block.links if x.startswith(kind + "-")]
        if not ids or not all(map(_id, ids)):
            raise ValueError("Incomplete identity")
    if block.role == "reserved" or not _id(block.receipt):
        return ("reserved",)
    if not _id(block.project) or not block.counts:
        raise ValueError("Invalid project or empty receipt")
    for (family, variant), n in block.counts.items():
        if not _id(family) or not _id(variant) or type(n) is not int or n < 1:
            raise ValueError("Invalid stratum")
    if block.role == "free":
        return (*ROLES, "unused")
    return (block.role,)


def _coverage(blocks, roles, families):
    by_role = defaultdict(set)
    evaluations = 0
    for b, r in zip(blocks, roles, strict=True):
        labels = {label for label, _ in b.counts}
        if r == "evaluation":
            if "benign" not in labels or len(labels) < 2:
                return False
            evaluations += 1
        by_role[r].update(labels)
    return (
        evaluations >= 2
        and by_role["evaluation"] >= families | {"benign"}
        and all("benign" in by_role[r] and len(by_role[r]) >= 2 for r in ("validation", "calibration"))
    )


def _volume(training, families):
    totals = Counter()
    attacks = Counter()
    sources = Counter()
    variants = defaultdict(set)
    for b in training:
        for (family, variant), n in b.counts.items():
            totals[b.project] += n
            if family != "benign":
                attacks[family] += n
                sources[b.project] += n
                variants[family].add(variant)
    n = totals.total()
    a = attacks.total()
    if n < 14_000_000 or a == n or any(len(variants[f]) < 2 for f in families):
        return 0
    core = {p for p in totals if 20 * totals[p] >= n and 20 * sources[p] >= a}
    if len(core) < 3:
        return 0
    if 2 * max(totals.values()) > n or 2 * max(sources.values()) > a or 4 * max(attacks.values()) > a:
        return 0
    return n


def _assignments(blocks, choices):
    """Bound the search and park free blocks that collide with an active identity."""
    order = sorted(range(len(blocks)), key=lambda i: len(choices[i]))
    stack = [((), frozenset())]
    visited = 0
    while stack:
        roles, seen = stack.pop()
        visited += 1
        if visited > MAX_PLANS:
            raise ValueError("Search budget exceeded, no maximum established")
        if len(roles) == len(blocks):
            by_index = dict(zip(order, roles, strict=True))
            yield tuple(by_index[i] for i in range(len(blocks)))
            continue
        i = order[len(roles)]
        links = frozenset(x.strip().casefold() for x in blocks[i].links)
        for role in reversed(choices[i]):
            if role == "unused":
                stack.append((roles + (role,), seen))
            elif not links & seen:
                stack.append((roles + (role,), seen | links))


def missing_coverage(blocks):
    """Necessary per-family checks only. Passing does not certify a split.

    Even if every other available training block could coexist, a mixed
    evaluation network must leave two independent-of-evaluation variants.
    """
    choices = [_choices(b) for b in blocks]
    links = [frozenset(x.strip().casefold() for x in b.links) for b in blocks]
    reserved = frozenset().union(*(s for s, c in zip(links, choices, strict=True) if c == ("reserved",)))
    available = [i for i, s in enumerate(links) if s.isdisjoint(reserved)]
    missing = set()
    for family in REQUIRED:
        variants = {i: {v for f, v in blocks[i].counts if f == family} for i in available}
        train = [i for i in available if "train" in choices[i] and variants[i]]
        for j in available:
            if "evaluation" not in choices[j] or not variants[j]:
                continue
            if not any(f == "benign" for f, _ in blocks[j].counts):
                continue
            possible = set()
            for i in train:
                if links[i].isdisjoint(links[j]):
                    possible.update(variants[i])
                if len(possible) >= 2:
                    break
            if len(possible) >= 2:
                break
        else:
            missing.add(family)
    return frozenset(missing)


def _search(blocks: list[Block]) -> Proposal | None:
    """Maximize training rows over reviewed blocks, including fixed exclusions."""
    receipts = set()
    choices = []
    for b in blocks:
        if b.receipt and b.receipt.strip().casefold() in receipts:
            raise ValueError("Repeated receipt")
        receipts.add(b.receipt.strip().casefold())
        choices.append(_choices(b))
    if missing_coverage(blocks):
        return None
    best = None
    for roles in _assignments(blocks, choices):
        active = [(b, r) for b, r in zip(blocks, roles, strict=True) if r in ROLES]
        families = REQUIRED | {f for b, _ in active for f, _ in b.counts if f != "benign"}
        if not _coverage(blocks, roles, families):
            continue
        rows = _volume([b for b, r in active if r == "train"], families)
        if rows and (best is None or rows > best.rows):
            best = Proposal(rows, roles)
    return best


def reconcile_events(blocks, events):
    """Check a sorted, source-independent SHA-256 ledger against the reviewed blocks.

    Caller supplies (digest, block index, family, variant) for every approved
    event, including unused candidate networks. Never open reserved data.
    """
    remaining = [Counter(b.counts) if _choices(b) != ("reserved",) else Counter() for b in blocks]
    previous = ""
    for digest, i, family, variant in events:
        if not re.fullmatch("[0-9a-f]{64}", digest) or digest <= previous:
            raise ValueError("Invalid, repeated or unordered event fingerprint")
        if type(i) is not int or not 0 <= i < len(blocks) or remaining[i][family, variant] < 1:
            raise ValueError("Unrecognized or excess event")
        remaining[i][family, variant] -= 1
        previous = digest
    if any(c.total() for c in remaining):
        raise ValueError("Incomplete ledger")
    return _search(blocks)
