"""Fail when Python inputs and reviewed lock snapshots no longer agree."""

import argparse
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK_DIR = Path("requirements-locks")
MANIFEST = LOCK_DIR / "snapshot.json"
INPUTS = (
    Path("backend/requirements.txt"),
    Path("ml/requirements-baseline.txt"),
    Path("requirements-dev.txt"),
)
TARGETS = ("ubuntu-24.04-x64", "windows-x64")
FILES = (
    *INPUTS,
    LOCK_DIR / "pip-bootstrap.txt",
    *(LOCK_DIR / f"{target}-{profile}.txt" for target in TARGETS for profile in ("runtime", "dev")),
)
NAME = r"([a-zA-Z0-9][a-zA-Z0-9._-]*)"
VERSION = r"([a-zA-Z0-9][a-zA-Z0-9.!+_-]*)"
SOURCE = re.compile(NAME + r"(?:\[[a-zA-Z0-9_,.-]+\])?==" + VERSION)
LOCKED = re.compile(NAME + "==" + VERSION + r" --hash=sha256:[0-9a-f]{64}")


def _pins(path: Path, pattern: re.Pattern[str], include: str | None = None) -> dict[str, str]:
    pins: dict[str, str] = {}
    includes: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("-r "):
            includes.append(line[3:])
            continue
        match = pattern.fullmatch(line)
        if match is None:
            raise ValueError(f"{path.name}: unsupported requirement or missing wheel hash: {line}")
        name, version = match.groups()
        name = re.sub(r"[-_.]+", "-", name.lower())
        if name in pins:
            raise ValueError(f"{path.name}: duplicate pin for {name}")
        pins[name] = version
    if includes != ([include] if include else []) or not pins:
        raise ValueError(f"{path.name}: wrong lock include or empty file")
    return pins


def snapshot(root: Path) -> dict[str, str]:
    inputs = tuple(_pins(root / source, SOURCE) for source in INPUTS)
    for target in TARGETS:
        prefix = root / LOCK_DIR
        runtime = _pins(prefix / f"{target}-runtime.txt", LOCKED)
        dev = _pins(prefix / f"{target}-dev.txt", LOCKED, f"{target}-runtime.txt")
        if runtime.keys() & dev.keys():
            raise ValueError(f"{target}: runtime and dev locks have overlapping pins")
        pairs = (("runtime", inputs[0], runtime), ("runtime", inputs[1], runtime), ("dev", inputs[2], dev))
        for profile, expected, actual in pairs:
            for name, version in expected.items():
                if actual.get(name) != version:
                    raise ValueError(f"{target} {profile}: expected {name}=={version}")
    if set(_pins(root / LOCK_DIR / "pip-bootstrap.txt", LOCKED)) != {"pip"}:
        raise ValueError("The pip bootstrap must lock exactly pip")
    return {path.as_posix(): _file_digest(root / path) for path in FILES}


def _file_digest(path: Path) -> str:
    # Text mode normalizes the CRLF that Git may use on Windows.
    contents = path.read_text(encoding="utf-8")
    return hashlib.sha256(contents.encode("utf-8")).hexdigest()


def verify(root: Path, *, refresh: bool = False) -> None:
    actual = snapshot(root)
    manifest = root / MANIFEST
    if refresh:
        manifest.write_text(
            json.dumps(actual, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n"
        )
        return
    expected = json.loads(manifest.read_text(encoding="utf-8"))
    if not isinstance(expected, dict):
        raise ValueError("Malformed lock snapshot")
    changed = sorted(
        name for name in actual.keys() | expected.keys() if actual.get(name) != expected.get(name)
    )
    if changed:
        raise ValueError("Refresh and reverify the Python locks: " + ", ".join(changed))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--refresh", action="store_true", help="record the reviewed lock snapshot after clean installs"
    )
    args = parser.parse_args()
    try:
        verify(ROOT, refresh=args.refresh)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("Python lock snapshot recorded." if args.refresh else "Python lock snapshot is current.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
