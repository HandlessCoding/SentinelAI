# Hash-checked Python installs

Use CPython 3.12.3 on Windows x64 or Ubuntu 24.04 x64. Start in a clean
virtual environment. From the repository root, using that environment's
Python, install the shared pip bootstrap and the target platform's lock:

```sh
python -m pip install --require-hashes --only-binary=:all: -r requirements-locks/pip-bootstrap.txt
python -m pip install --require-hashes --only-binary=:all: -r requirements-locks/windows-x64-dev.txt
python -m pip check
python -m pip_audit --local --progress-spinner off --timeout 15
```

On Ubuntu select `ubuntu-24.04-x64-dev.txt`. For only the backend and ML
dependencies, use the matching `-runtime.txt`; it excludes development
and audit tools. The dev lock includes the matching runtime lock. Bootstrap
pip first: the audit tool's dependency chain requires pip to be present.

To install from approved downloaded wheels, use the same install commands
with `--no-index --find-links <wheel-directory>` for all three profiles
including bootstrap. For the download step use `pip download` with the same
target, lock and hash options. Do not remove hash checking if a download
does not match the selected wheel.

The three existing requirements files remain the inputs for version
decisions. These locks record the previously verified dependency versions,
with one exact PyPI wheel and SHA-256 per package and platform. The Windows
lock includes `tzdata`; shared versions are identical. To refresh the locks,
resolve the three inputs in clean environments on both target platforms,
review version changes, download only the approved wheels, record their
SHA-256 hashes (for example via `pip hash`), and repeat fresh installs,
`pip check`, the audit and smoke tests.

After verified installs on both platforms, record the reviewed inputs and
lockfiles with `python -B -m verification.check_python_locks --refresh`.
Check without refreshing using `python -B -m verification.check_python_locks`.
The CI patch runs the read-only check first; a stale snapshot or direct
pin mismatch fails the existing Python job. Do not refresh the snapshot
to dismiss a failed install or dependency audit.

The CI patch does not change the G37 sensor bundle, branch rules, or
production. Hosted checks must pass before adopting the patch. See the
[dependency audit and verification record](../docs/PYTHON_DEPENDENCY_LOCKING_AUDIT.md).
