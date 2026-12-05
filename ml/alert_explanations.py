"""Explain a supported forest prediction without retaining its feature values."""

from math import fsum

import numpy as np
from sklearn.ensemble import RandomForestClassifier

METHOD = "forest_path_v1"
MAX_FACTORS = 4
SCORE_ATOL = 1e-10


def source_columns(preprocessor, width, input_count):
    """Map transformed columns to the original predictor index."""
    groups = np.full(width, -1, dtype=np.intp)
    for name, transformer, columns in preprocessor.transformers_:
        output = preprocessor.output_indices_[name]
        if name == "categorical":
            indices = np.repeat(columns, [len(values) for values in transformer.categories_])
        elif name == "numeric":
            indices = columns
        elif output.start == output.stop:
            continue
        else:
            raise ValueError("Unsupported transformed columns.")
        groups[output] = indices
    if np.any((groups < 0) | (groups >= input_count)):
        raise ValueError("Unsupported feature mapping.")
    return groups


def accumulate_tree(tree, features, groups, totals):
    """Count the change at each visited split against its source predictor."""
    nodes = tree.tree_
    weights = nodes.value[:, 0, :]
    probabilities = weights[:, 1] / weights.sum(axis=1)
    parents = np.zeros(nodes.node_count, dtype=np.intp)
    splits = np.flatnonzero(nodes.children_left != -1)
    parents[nodes.children_left[splits]] = splits
    parents[nodes.children_right[splits]] = splits
    path = tree.decision_path(features)
    rows = np.repeat(np.arange(features.shape[0]), np.diff(path.indptr))
    keep = path.indices != 0
    children = path.indices[keep]
    ancestors = parents[children]
    deltas = probabilities[children] - probabilities[ancestors]
    np.add.at(totals, (rows[keep], groups[nodes.feature[ancestors]]), deltas)
    return float(probabilities[0])


def summarize(baseline, contributions, feature_names):
    ranked = sorted(
        ((name, float(delta)) for name, delta in zip(feature_names, contributions, strict=True) if delta != 0),
        key=lambda item: (-abs(item[1]), item[0]),
    )
    return {
        "method": METHOD,
        "baseline_probability": baseline,
        "factors": [{"feature": name, "contribution": value} for name, value in ranked[:MAX_FACTORS]],
        "other_contribution": fsum(value for _, value in ranked[MAX_FACTORS:]),
    }


def explain_forest(pipeline, validated_records, feature_names, expected_scores):
    """Return bounded per-record summaries only if they reconstruct the recorded score."""
    if list(pipeline.named_steps) != ["preprocessor", "classifier"]:
        raise ValueError("Unsupported scoring pipeline.")
    forest = pipeline.named_steps["classifier"]
    if not isinstance(forest, RandomForestClassifier) or not np.array_equal(forest.classes_, [0, 1]):
        raise ValueError("Unsupported classifier.")
    preprocessor = pipeline.named_steps["preprocessor"]
    features = preprocessor.transform(validated_records).astype(np.float32, copy=False)
    input_count = len(feature_names)
    groups = source_columns(preprocessor, features.shape[1], input_count)
    totals = np.zeros((features.shape[0], input_count))
    baseline = fsum(accumulate_tree(tree, features, groups, totals) for tree in forest.estimators_)
    baseline /= len(forest.estimators_)
    totals /= len(forest.estimators_)
    if not np.isfinite(totals).all() or not np.allclose(
        baseline + totals.sum(axis=1), expected_scores, rtol=0, atol=SCORE_ATOL
    ):
        raise ValueError("Explanation does not reconstruct the recorded score.")
    return [summarize(baseline, row, feature_names) for row in totals]
