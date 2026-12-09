import contextlib
import csv
import io
import json
import unittest
from unittest.mock import patch

from ml.train_model import DEFAULT_ARTIFACT_DIR, MODEL_VERSION, TRAINING_CSV, main


class TrainingCliOutputTests(unittest.TestCase):
    def test_success_does_not_publish_training_metadata(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        metadata = {
            "training": {"file": "private-training-name.csv", "sha256": "private-dataset-digest"},
            "pipeline_sha256": "private-package-digest",
        }
        with (
            patch("ml.train_model.train_and_package", return_value=metadata) as package,
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            self.assertEqual(main([]), 0)
        package.assert_called_once_with(TRAINING_CSV, DEFAULT_ARTIFACT_DIR)
        self.assertEqual(json.loads(stdout.getvalue()), {"status": "packaged", "model_version": MODEL_VERSION})
        self.assertEqual(stderr.getvalue(), "")

    def test_failure_never_prints_exception_details(self):
        for error in (FileExistsError, OSError, ValueError, csv.Error):
            with self.subTest(error=error.__name__):
                stdout, stderr = io.StringIO(), io.StringIO()
                with (
                    patch("ml.train_model.train_and_package", side_effect=error("private-fixture-detail")),
                    contextlib.redirect_stdout(stdout),
                    contextlib.redirect_stderr(stderr),
                ):
                    self.assertEqual(main([]), 1)
                self.assertEqual(stdout.getvalue(), "")
                self.assertTrue(stderr.getvalue().startswith("Model packaging failed: "))
                self.assertNotIn("private-fixture-detail", stderr.getvalue())
