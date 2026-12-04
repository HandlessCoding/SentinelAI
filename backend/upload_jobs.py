"""Queue prepared records for an authenticated analyst's resumable upload."""

import os
from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException, Path, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert
from starlette.concurrency import run_in_threadpool

from backend.batch_processing import request_digest
from backend.csv_uploads import _prepare_upload
from backend.investigations import Database
from backend.models import UploadChunk, UploadJob
from backend.request_limits import JSONRequestRoute
from backend.schemas import MAX_BATCH_SIZE, PredictRequest
from ml.inference import OPTIONAL_METADATA_COLUMNS, InputValidationError, validate_columns, validated_batch

router = APIRouter(prefix="/upload-jobs", route_class=JSONRequestRoute)
# Keep ordinals representable as exact integers by browser clients and PostgreSQL.
MAX_ORDINAL = 2**53 - 1
ChunkOrdinal = Annotated[int, Path(ge=1, le=MAX_ORDINAL)]


class CreateUpload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_digest: str = Field(pattern=r"^[0-9a-f]{64}$")


class FinishUpload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    chunk_count: int = Field(strict=True, ge=1, le=MAX_ORDINAL)


class UploadSummary(BaseModel):
    job_id: UUID
    status: Literal["uploading", "sealed"]
    chunk_count: int
    record_count: int


def upload_jobs_enabled(*, authenticated: bool) -> bool:
    mode = os.environ.get("SENTINELAI_UPLOAD_JOBS", "disabled")
    if mode == "disabled":
        return False
    if mode != "enabled" or not authenticated:
        raise ValueError("Upload jobs require enabled analyst authentication.")
    return True


def find_job(db, job_id, *, lock=False):
    job = db.get(UploadJob, job_id, with_for_update=lock)
    if job is None:
        raise HTTPException(status_code=404, detail="Upload job not found.")
    return job


def summary(job):
    return UploadSummary(
        job_id=job.id,
        status="uploading" if job.sealed_at is None else "sealed",
        chunk_count=job.chunk_count,
        record_count=job.record_count,
    )


@router.get("/capability")
def upload_capability():
    return {"enabled": True}


@router.put("/{job_id}", response_model=UploadSummary, status_code=201)
def create_upload_job(job_id: UUID, upload: CreateUpload, db: Database, response: Response):
    """Create an upload using a client-generated UUID for safe request replay."""
    job = db.scalar(
        insert(UploadJob).values(id=job_id, source_digest=upload.source_digest)
        .on_conflict_do_nothing(index_elements=[UploadJob.id]).returning(UploadJob)
    )
    if job is None:
        job = find_job(db, job_id)
        if job.source_digest != upload.source_digest:
            raise HTTPException(status_code=409, detail="Choose the original file to resume this upload.")
        response.status_code = 200
        return summary(job)
    result = summary(job)
    db.commit()
    return result


@router.get("/{job_id}", response_model=UploadSummary)
def get_upload_job(job_id: UUID, db: Database):
    return summary(find_job(db, job_id))


@router.put("/{job_id}/chunks/{ordinal}", response_model=UploadSummary, status_code=201)
def enqueue_chunk(job_id: UUID, ordinal: ChunkOrdinal, batch: PredictRequest, db: Database, response: Response):
    """Save the next contiguous chunk or replay a matching submission."""
    try:
        for record in batch.records:
            validate_columns(record.keys(), include_unexpected_names=False)
        validated_batch(batch.records)
    except InputValidationError:
        raise HTTPException(status_code=422, detail="Records must match the expected UNSW-NB15 feature schema.") from None

    records = [
        {name: value for name, value in record.items() if name not in OPTIONAL_METADATA_COLUMNS}
        for record in batch.records
    ]
    return queue_records(job_id, ordinal, records, db, response)


@router.put("/{job_id}/csv-chunks/{ordinal}", response_model=UploadSummary, status_code=201)
async def enqueue_csv_chunk(job_id: UUID, ordinal: ChunkOrdinal, request: Request, db: Database, response: Response):
    prepared = await _prepare_upload(request, require_deliverable=False)
    if len(prepared.records) > MAX_BATCH_SIZE:
        raise HTTPException(status_code=413, detail="Send at most 100 records in one CSV chunk.")
    return await run_in_threadpool(queue_records, job_id, ordinal, prepared.records, db, response)


def queue_records(job_id, ordinal, records, db, response):
    digest = request_digest(records)
    job = find_job(db, job_id, lock=True)
    if ordinal <= job.chunk_count:
        previous = db.get(UploadChunk, (job_id, ordinal))
        if previous is None or previous.request_sha256 != digest:
            raise HTTPException(status_code=409, detail="That chunk number was used for different records.")
        response.status_code = 200
        return summary(job)
    if job.sealed_at is not None:
        raise HTTPException(status_code=409, detail="This upload is sealed.")
    if ordinal != job.chunk_count + 1:
        raise HTTPException(status_code=409, detail="Upload chunks must arrive in order.")

    pending = db.scalar(select(func.count()).select_from(UploadChunk).where(
        UploadChunk.job_id == job_id, UploadChunk.status.in_(("queued", "running", "failed")),
    ))
    if pending >= 8:
        raise HTTPException(status_code=429, detail="This upload is waiting for scoring or failed chunks to retry.")

    db.add(UploadChunk(
        job_id=job_id, ordinal=ordinal, first_record=job.record_count + 1, request_sha256=digest,
        record_count=len(records), records=records,
    ))
    job.chunk_count += 1
    job.record_count += len(records)
    result = summary(job)
    db.commit()
    return result


@router.put("/{job_id}/finish", response_model=UploadSummary)
def finish_upload(job_id: UUID, upload: FinishUpload, db: Database):
    """Seal an upload once every declared chunk has been committed."""
    job = find_job(db, job_id, lock=True)
    if job.chunk_count != upload.chunk_count:
        raise HTTPException(status_code=409, detail="The declared chunk count does not match the saved upload.")
    if job.sealed_at is None:
        job.sealed_at = datetime.now(UTC)
        result = summary(job)
        db.commit()
        return result
    return summary(job)


class UploadProgress(UploadSummary):
    scored_records: int
    failed_chunks: list[int]
    more_failures: bool


class UploadChunkResult(BaseModel):
    ordinal: int
    first_record: int
    record_count: int
    status: Literal["queued", "running", "succeeded", "failed"]
    model_version: str | None
    decision_threshold: float | None
    failure_code: str | None
    predictions: list[dict] | None


@router.get("/{job_id}/progress", response_model=UploadProgress)
def get_upload_progress(job_id: UUID, db: Database):
    job = find_job(db, job_id)
    uploaded = (UploadChunk.job_id == job_id, UploadChunk.ordinal <= job.chunk_count)
    chunks = select(UploadChunk).where(*uploaded)
    scored = db.scalar(
        select(func.coalesce(func.sum(UploadChunk.record_count), 0))
        .where(*uploaded, UploadChunk.status == "succeeded")
    )
    failures = list(db.scalars(
        chunks.with_only_columns(UploadChunk.ordinal)
        .where(UploadChunk.status == "failed").order_by(UploadChunk.ordinal).limit(21)
    ))
    return UploadProgress(
        **summary(job).model_dump(), scored_records=scored, failed_chunks=failures[:20],
        more_failures=len(failures) > 20,
    )


@router.get("/{job_id}/chunks/{ordinal}", response_model=UploadChunkResult)
def get_upload_chunk(job_id: UUID, ordinal: ChunkOrdinal, db: Database):
    chunk = db.get(UploadChunk, (job_id, ordinal))
    if chunk is None:
        raise HTTPException(status_code=404, detail="Upload chunk not found.")
    return UploadChunkResult.model_validate(chunk, from_attributes=True)


@router.post("/{job_id}/chunks/{ordinal}/retry", response_model=UploadChunkResult)
def retry_chunk(job_id: UUID, ordinal: ChunkOrdinal, db: Database):
    chunk = db.scalar(
        update(UploadChunk)
        .where(UploadChunk.job_id == job_id, UploadChunk.ordinal == ordinal, UploadChunk.status == "failed")
        .values(status="queued", failure_code=None)
        .returning(UploadChunk)
    )
    if chunk is None:
        return get_upload_chunk(job_id, ordinal, db)
    result = UploadChunkResult.model_validate(chunk, from_attributes=True)
    db.commit()
    return result
