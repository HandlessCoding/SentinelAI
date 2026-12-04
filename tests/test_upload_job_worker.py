import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from backend.upload_job_worker import score_chunk


class UploadJobWorkerTests(unittest.TestCase):
    def setUp(self):
        self.chunk = SimpleNamespace(records=[{"proto": "tcp"}], record_count=1, status="queued")
        self.model = Mock(model_version="fixture", decision_threshold=0.5)
        self.model.predict.return_value = [{"label": 0, "classification": "normal", "attack_probability": 0.1}]

    def test_success_stores_result_and_drops_uploaded_records(self):
        score_chunk(self.chunk, self.model, None, None)
        self.assertEqual(self.chunk.status, "succeeded")
        self.assertEqual(self.chunk.predictions, self.model.predict.return_value)
        self.assertIsNone(self.chunk.records)
        self.assertEqual(self.chunk.model_version, "fixture")

    def test_failure_keeps_input_and_exposes_only_a_fixed_code(self):
        self.model.predict.side_effect = RuntimeError("fixture detail")
        with self.assertLogs("backend.upload_job_worker", "WARNING") as captured:
            score_chunk(self.chunk, self.model, None, None)
        self.assertEqual(self.chunk.status, "failed")
        self.assertEqual(self.chunk.failure_code, "scoring_failed")
        self.assertEqual(self.chunk.records, [{"proto": "tcp"}])
        self.assertNotIn("fixture detail", captured.output[0])

    def test_model_mismatch_skips_scoring(self):
        score_chunk(self.chunk, self.model, "previous-fixture", 0.5)
        self.assertEqual(self.chunk.failure_code, "model_changed")
        self.model.predict.assert_not_called()
