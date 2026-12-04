"""Process one durable upload chunk per transaction."""

import argparse
import logging
import time

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.database import get_engine
from backend.main import load_local_model
from backend.models import UploadChunk, UploadJob

logger = logging.getLogger(__name__)


def score_chunk(chunk, model, previous_model_version, previous_threshold):
    if previous_model_version is not None and (
        model.model_version != previous_model_version or model.decision_threshold != previous_threshold
    ):
        chunk.status = "failed"
        chunk.failure_code = "model_changed"
        return

    try:
        predictions = model.predict(chunk.records)
        if len(predictions) != chunk.record_count:
            raise ValueError("Unexpected prediction count.")
    except Exception as error:
        logger.warning("Upload chunk scoring failed (%s)", type(error).__name__)
        chunk.status = "failed"
        chunk.failure_code = "scoring_failed"
        return

    chunk.predictions = predictions
    chunk.model_version = model.model_version
    chunk.decision_threshold = model.decision_threshold
    chunk.records = None
    chunk.failure_code = None
    chunk.status = "succeeded"


def process_next(db: Session, model) -> bool:
    """Claim and finish a chunk atomically. An interrupted transaction leaves it queued."""
    with db.begin():
        chunk = db.scalar(
            select(UploadChunk)
            .where(UploadChunk.status == "queued")
            .order_by(UploadChunk.job_id, UploadChunk.ordinal)
            .limit(1)
            .with_for_update(skip_locked=True)
        )
        if chunk is None:
            return False
        # Serialize model selection within one job, including across worker processes.
        db.get(UploadJob, chunk.job_id, with_for_update=True)
        previous = db.execute(
            select(UploadChunk.model_version, UploadChunk.decision_threshold)
            .where(UploadChunk.job_id == chunk.job_id, UploadChunk.status == "succeeded")
            .limit(1)
        ).first()
        version, threshold = previous if previous is not None else (None, None)
        score_chunk(chunk, model, version, threshold)
        return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true", help="Process at most one queued chunk and exit.")
    args = parser.parse_args()
    model = load_local_model()
    with Session(get_engine()) as db:
        while True:
            processed = process_next(db, model)
            if args.once:
                return
            if not processed:
                time.sleep(0.5)


if __name__ == "__main__":
    main()
