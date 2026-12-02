"""Launch one of the two manifest-pinned G37 guest roles."""

import argparse
import os
from pathlib import Path
from uuid import UUID

from ml.lab_registry import read_object
from verification.g37_fixture import run_pilot_client
from verification.g37_host_permit import serial_host_permit
from verification.g37_plan import load_pilot_plan


def require_guest_identity(expected: str) -> None:
    observed = Path("/sys/class/dmi/id/product_uuid").read_text(encoding="ascii").strip()
    # VirtualBox presents the UUID fields in SMBIOS little-endian order on these guests.
    if UUID(bytes_le=UUID(observed).bytes) != UUID(expected):
        raise ValueError("The G37 launcher is running on a different guest than the manifest permits")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("sensor", "client"))
    parser.add_argument("manifest", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("route_probes", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--nonce", required=True)
    parser.add_argument("--worker-user")
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        parser.error("Run the approved guest capture setup from its operator console")
    if args.role == "sensor" and not args.worker_user:
        parser.error("The sensor requires a host permit and an unprivileged worker identity")
    if args.role == "client" and args.worker_user:
        parser.error("The client does not take sensor operator arguments")
    repo = Path(__file__).resolve().parents[1]
    manifest, sessions = load_pilot_plan(repo, args.manifest, args.fixture)
    role_entry = "pilot_candidate" if args.role == "sensor" else "client"
    entry = manifest[role_entry]
    require_guest_identity(entry["virtualbox_uuid"])
    route_probes = read_object(args.route_probes)
    os.umask(0o077)
    if args.role == "client":
        with serial_host_permit(args.nonce) as permit:
            run_pilot_client(args.output.resolve(), sessions, route_probes, permit.require_live)
        print("G37_CLIENT_FIXTURES_COMPLETE", flush=True)
        return

    import pwd

    from backend.database import get_engine
    from verification.g37_guest_pilot import GuestPilot

    worker = pwd.getpwnam(args.worker_user)
    engine = get_engine()
    with serial_host_permit(args.nonce) as permit:
        result = GuestPilot(
            args.output.resolve(),
            repo,
            manifest,
            sessions,
            route_probes,
            engine,
            worker.pw_uid,
            worker.pw_gid,
            permit.require_live,
        ).execute()
        permit.require_live()
        print(f"G37_GUEST_MEASUREMENTS_COMPLETE rows={result.final.rows_seen}", flush=True)


if __name__ == "__main__":
    main()
