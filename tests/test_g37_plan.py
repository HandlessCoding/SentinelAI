"""Check run-specific identities cannot change the pinned pilot workload."""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from verification.g37_plan import load_pilot_plan


class PilotPlanTests(unittest.TestCase):
    def test_accepts_fresh_identities_and_rejects_changes_to_pinned_sensor_policy(self):
        repo = Path(__file__).resolve().parents[1]
        manifest = json.loads((repo / "examples/g37_run_manifest.json").read_bytes())
        fixture = json.loads((repo / "examples/lab_benign_pilot.json").read_bytes())
        sample = fixture["sessions"][0]
        fixture["sessions"] = [
            {**sample, "capture_id": phase["capture"], "session_id": phase["session"], "seed": index}
            for index, phase in enumerate(manifest["phases"].values(), 1)
        ]
        manifest["sensor"]["source_id"] = "other-pilot-source"
        with TemporaryDirectory() as folder:
            manifest_path = Path(folder) / "manifest.json"
            fixture_path = Path(folder) / "fixture.json"
            fixture_path.write_text(json.dumps(fixture), encoding="utf-8")
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            approved, sessions = load_pilot_plan(repo, manifest_path, fixture_path)
            self.assertEqual(len(sessions), 4)
            self.assertEqual(approved["sensor"]["source_id"], "other-pilot-source")
            manifest["sensor"]["alembic_revision"] = "different"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "approved reference"):
                load_pilot_plan(repo, manifest_path, fixture_path)
