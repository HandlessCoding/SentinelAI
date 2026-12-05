"""Value comparison for the offline parser contract."""

import json


def same_output(observed: dict, expected: dict) -> bool:
    """Ignore object-key order, not JSON value types such as bool versus int."""
    return json.dumps(observed, sort_keys=True) == json.dumps(expected, sort_keys=True)
