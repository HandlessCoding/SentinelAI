"""Screen aggregate development receipts without accessing recordings or models."""

import argparse
import json
import sys

MAX_RECEIPT_BYTES = 16_384
MIN_PER_CLASS = 1_000
MIN_COVERAGE_PERCENT = 90
COUNT_FIELDS = ("eligible", "benign", "attack", "unknown")
REVIEW_FIELDS = ("rights", "lineage", "independence", "feature_parity", "label_join")


def evidence_present(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def screen(receipt: object) -> list[str]:
    """Return reasons a receipt does not pass initial mixed development screening."""
    if not isinstance(receipt, dict):
        return ["invalid_receipt"]
    if receipt.get("partition") != "development":
        return ["not_development"]
    counts = receipt.get("counts")
    if not isinstance(counts, dict) or set(counts) != set(COUNT_FIELDS):
        return ["invalid_counts"]
    if any(type(counts[key]) is not int or counts[key] < 0 for key in COUNT_FIELDS):
        return ["invalid_counts"]
    labeled = counts["attack"] + counts["benign"]
    total = counts["eligible"]
    if total == 0 or labeled + counts["unknown"] != total:
        return ["invalid_counts"]
    review = receipt.get("review")
    if not isinstance(review, dict):
        review = {}
    reasons = [f"missing_{key}_review" for key in REVIEW_FIELDS if not evidence_present(review.get(key))]
    if min(counts["attack"], counts["benign"]) < MIN_PER_CLASS:
        reasons.append("insufficient_class_support")
    if labeled * 100 < total * MIN_COVERAGE_PERCENT:
        reasons.append("insufficient_label_coverage")
    return reasons


def unique_object(fields: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in fields:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    payload = sys.stdin.buffer.read(MAX_RECEIPT_BYTES + 1)
    try:
        if len(payload) > MAX_RECEIPT_BYTES:
            raise ValueError("receipt too large")
        receipt = json.loads(payload, object_pairs_hook=unique_object)
    except (ValueError, RecursionError):
        print(json.dumps({"status": "invalid", "reasons": ["invalid_json"]}))
        return 2
    reasons = screen(receipt)
    print(json.dumps({"status": "screened_out" if reasons else "review_required", "reasons": reasons}))
    return int(bool(reasons))


if __name__ == "__main__":
    raise SystemExit(main())
