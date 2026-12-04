"""Verify worker rollback and locking on a disposable PostgreSQL schema."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from types import SimpleNamespace
from uuid import uuid4

from sqlalchemy.orm import Session
from test_investigations import PostgreSQLSchemaTestCase

from backend.models import UploadChunk, UploadJob
from backend.schemas import example_record
from backend.upload_job_worker import process_next

PREDICTION = {"label": 0, "classification": "normal", "attack_probability": 0.1}


class UploadJobPostgreSQLTests(PostgreSQLSchemaTestCase):
    def queue(self, chunks):
        job_id = uuid4()
        with Session(self.engine) as db, db.begin():
            db.add(UploadJob(id=job_id, source_digest="0" * 64, chunk_count=chunks, record_count=chunks))
            db.flush()
            db.add_all(UploadChunk(
                job_id=job_id, ordinal=index, first_record=index, record_count=1,
                request_sha256="0" * 64, records=[example_record],
            ) for index in range(1, chunks + 1))
        return job_id

    def test_interrupt_rolls_back_claim_and_a_new_worker_can_score_it(self):
        job_id = self.queue(1)

        def interrupted(_):
            raise KeyboardInterrupt

        model = SimpleNamespace(model_version="synthetic", decision_threshold=0.5, predict=interrupted)
        with Session(self.engine) as db, self.assertRaises(KeyboardInterrupt):
            process_next(db, model)
        with Session(self.engine) as db:
            self.assertEqual(db.get(UploadChunk, (job_id, 1)).status, "queued")
        model.predict = lambda _: [PREDICTION]
        with Session(self.engine) as db:
            self.assertTrue(process_next(db, model))
        with Session(self.engine) as db:
            chunk = db.get(UploadChunk, (job_id, 1))
            self.assertEqual((chunk.status, chunk.predictions, chunk.records), ("succeeded", [PREDICTION], None))

    def test_concurrent_workers_process_distinct_chunks(self):
        job_id = self.queue(2)
        barrier = Barrier(2)

        def execute():
            model = SimpleNamespace(model_version="synthetic", decision_threshold=0.5,
                                    predict=lambda _: [PREDICTION])
            with Session(self.engine) as db:
                barrier.wait(timeout=5)
                return process_next(db, model)

        with ThreadPoolExecutor(max_workers=2) as workers:
            tasks = [workers.submit(execute) for _ in range(2)]
            self.assertEqual([task.result(timeout=10) for task in tasks], [True, True])
        with Session(self.engine) as db:
            self.assertEqual([db.get(UploadChunk, (job_id, i)).status for i in (1, 2)], ["succeeded", "succeeded"])
