"""Keep optional explanation failures out of the alert save path."""

import logging
from math import fsum, isclose

from pydantic import ValidationError

from backend.investigation_schemas import AlertExplanationInfo
from ml.alert_explanations import SCORE_ATOL
from ml.inference import InferenceModel

logger = logging.getLogger(__name__)


def explain_alerts(model, records, predictions):
    if not isinstance(model, InferenceModel):
        return {}
    indices = [index for index, row in enumerate(predictions) if row["label"] == 1]
    if not indices:
        return {}
    try:
        summaries = model.explain(
            [records[index] for index in indices],
            [predictions[index]["attack_probability"] for index in indices],
        )
        return {
            index: AlertExplanationInfo.model_validate(summary).model_dump(mode="json")
            for index, summary in zip(indices, summaries, strict=True)
        }
    except Exception as error:
        logger.warning("Alert explanation unavailable (%s)", type(error).__name__)
        return {}


def explanation_info(payload, score):
    if payload is None:
        return None
    try:
        summary = AlertExplanationInfo.model_validate(payload)
        reconstructed = fsum([
            summary.baseline_probability, summary.other_contribution,
            *(factor.contribution for factor in summary.factors),
        ])
        if isclose(reconstructed, score, rel_tol=0, abs_tol=SCORE_ATOL):
            return summary
    except (ValidationError, OverflowError):
        pass
    logger.warning("Stored alert explanation does not match its contract or saved score")
    return None
