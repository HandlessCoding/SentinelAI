"""Load the pinned G37 workload and its run-specific identities."""

from ml.lab_benign import plan
from ml.lab_registry import identifier, read_object
from verification.g37 import load_manifest, read_pinned_fixture

PHASES = ("baseline", "normal", "recovery_old", "recovery_new")


def load_pilot_plan(repo, manifest_path, fixture_path):
    reference = load_manifest(repo)
    manifest = read_object(manifest_path)
    if any(manifest[key] != reference[key] for key in ("fixture", "measurement", "version")):
        raise ValueError("Pilot fixture or thresholds differ from the approved reference")
    sessions = plan(read_object(fixture_path))
    phases = manifest["phases"]
    expected = read_pinned_fixture(repo, reference)["sessions"][0]["connections"]
    if tuple(sessions) != tuple(phases[name]["capture"] for name in PHASES):
        raise ValueError("Fixture sequence differs from the approved pilot phases")
    for phase in PHASES:
        spec, _ = sessions[phases[phase]["capture"]]
        if spec["session_id"] != phases[phase]["session"] or spec["connections"] != expected:
            raise ValueError("Fixture identity or benign workload differs from the approved pilot")
        for limit in ("seconds", "unread_flows"):
            if phases[phase].get(limit) != reference["phases"][phase].get(limit):
                raise ValueError("Phase window differs from the approved pilot")
    sensor = manifest["sensor"]
    if sensor.keys() - reference["sensor"].keys() - {"virtualbox_name", "virtualbox_uuid"}:
        raise ValueError("Unexpected run-specific sensor fields")
    for key, value in reference["sensor"].items():
        if key != "source_id" and sensor[key] != value:
            raise ValueError("Sensor runtime differs from the approved reference")
    for name in ("source_id", "site", "observation_point"):
        identifier(manifest["sensor"][name])
    return manifest, sessions
