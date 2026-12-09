"""Process one durable upload chunk per transaction."""

import argparse
import logging
import time
from datetime import UTC, datetime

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


def next_job(db: Session):
    # Acquire the job lock before touching chunks, as enqueue/retry/discard do.
    queued = select(UploadChunk.job_id).where(
        UploadChunk.job_id == UploadJob.id, UploadChunk.status == "queued",
    ).exists()
    return db.scalar(
        select(UploadJob)
        .where(UploadJob.discarded_at.is_(None), UploadJob.finished_at.is_(None), queued)
        .order_by(UploadJob.created_at, UploadJob.id)
        .limit(1)
        .with_for_update()
    )


def process_next(db: Session, model) -> bool:
    """Score a queued chunk and advance its durable progress atomically."""
    with db.begin():
        job = next_job(db)
        if job is None:
            return False
        chunk = db.scalar(
            select(UploadChunk)
            .where(UploadChunk.job_id == job.id, UploadChunk.status == "queued")
            .order_by(UploadChunk.ordinal)
            .limit(1)
        )
        if chunk is None:
            return False
        previous = db.execute(
            select(UploadChunk.model_version, UploadChunk.decision_threshold)
            .where(UploadChunk.job_id == job.id, UploadChunk.status == "succeeded")
            .limit(1)
        ).first()
        version, threshold = previous if previous is not None else (None, None)
        score_chunk(chunk, model, version, threshold)
        if chunk.status == "succeeded":
            advance_scored(job, chunk)
        return True


def advance_scored(job, chunk):
    if job.flagged_only:
        chunk.predictions = [
            {**prediction, "record_number": chunk.first_record + offset}
            for offset, prediction in enumerate(chunk.predictions) if prediction["label"] == 1
        ]
    job.scored_records += chunk.record_count
    if job.sealed_at is not None and job.scored_records == job.record_count:
        job.finished_at = datetime.now(UTC)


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
