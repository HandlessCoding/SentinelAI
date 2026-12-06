# SentinelAI coding standards

Use the [glossary](../GLOSSARY.md) in UI copy, documentation, and new code.
Preserve established serialized names, migrations, and research fingerprints.
Keep review focused on correctness, recovery, compatibility, security, and
testable behavior. Update this guide, the pins, and CI when the stack changes.

## Python

Use Python 3.12 conventions, descriptive names, explicit error handling, and
type annotations at new application boundaries where they clarify the contract.
Ruff enforces correctness, Bugbear, and targeted security rules for dynamic
execution, weak hashes, unsafe YAML, suspicious SQL construction, and shell
wildcards. Import ordering is enforced in the backend and migrations. The
Ruff configuration lists deferred research and test rules to preserve
historical fingerprints and keep the first increment focused. Formatting
covers the database boundary and its tests. Expand formatting with substantive
edits. Treat any new enabled diagnostic as a failed check.

```powershell
& .\.venv\Scripts\python.exe -m pip install --only-binary=:all: -r requirements-dev.txt
& .\.venv\Scripts\python.exe -m ruff check backend migrations ml tests verification tools/herdr
& .\.venv\Scripts\python.exe -m ruff format --check backend/database.py tests/test_database.py
& .\.venv\Scripts\python.exe -m ruff check --select C901 --exit-zero backend
& .\.venv\Scripts\python.exe -m pip_audit --progress-spinner off --timeout 15
```

Run the Herdr controller tests with Python 3.12 before submitting controller
changes. The suite uses simulated CLI responses and a temporary SQLite database,
so it runs without live agents or provider access.

```powershell
& .\.venv\Scripts\python.exe -m ruff format --check tools/herdr
& .\.venv\Scripts\python.exe -B -m unittest discover -s tools/herdr -v
```

## TypeScript and React

Keep strict TypeScript checks enabled. Handle asynchronous results at the
component or request boundary and keep the rendered analyst workflows under
test. ESLint enforces selected typed checks, the Rules of Hooks, and JSX
accessibility semantics. Prettier checks the CSV batch planner. Keep the lockfile
and lint plugins in sync. The JSX accessibility plugin currently declares
support through ESLint 9. Recheck compatibility before updating the major.

```powershell
Set-Location frontend
npm.cmd ci
npm.cmd run format:check
npm.cmd run lint
npm.cmd run typecheck
npm.cmd test
npm.cmd run build
npm.cmd audit --audit-level=high
```

## Required checks and advisory metrics

Pull requests must pass the required checks against current main. The Python
dependency audit checks the installed tree, including transitive dependencies,
and fails on an advisory or an audit error. Pyright standard mode checks the
database, request limits, and batch processing. Exact-duplication scanning
allows no reported clones of at least 6 lines and 50 tokens in backend and
frontend production sources. Benchmark setup and correctness assertions must
pass; timings are observations, not pass/fail budgets.

Complexity and React exhaustive-dependency warnings remain advisory. The
existing React warnings include intentional reload triggers. Review new or
worsened warnings; do not remove a trigger without verifying refresh behavior.
Set a reviewed baseline before promoting these metrics to required checks.

From the repository root after installing both dependency sets, run the scoped
Pyright and duplication checks locally using the lockfile tools.

~~~~powershell
& .\frontend\node_modules\.bin\pyright.cmd --pythonpath .\.venv\Scripts\python.exe
& .\frontend\node_modules\.bin\jscpd.cmd --min-lines 6 --min-tokens 50 --threshold 0 --format python,typescript,tsx --ignore '**/*.test.ts,**/*.test.tsx,**/__pycache__/**' --fail-on-empty --no-colors --no-tips backend frontend/src
~~~~

JavaScript advisory results at high or critical severity fail CI. The scanner
reports lower severities for review. Gitleaks scans checked-out commit history,
including merge commit patches, with secret values redacted. It fails on findings
and uses the pinned default rules independently of checkout-local ignore files.
Prefer native GitHub secret scanning and push protection to catch credentials before they
land. [Workflow](../.github/workflows/ci.yml) · [GitHub push protection](https://docs.github.com/en/code-security/concepts/secret-security/push-protection)

Static checks identify code patterns. Use functional and integration tests for
transaction outcomes, exact retries, file recovery, browser behavior, and access
boundaries. Use profiles and reproducible benchmarks for resource and latency
claims. [G37 verification cases](RELIABILITY_TESTING.md#g37-verification-to-implement)

## Rust experimental components

The standalone Zeek parser pins Rust 1.94.0, rustfmt, and Clippy in its
toolchain file. Commit its Cargo.lock. CI builds the release binary,
checks formatting, denies Clippy warnings, runs locked tests and the
Python differential harness, and audits the lockfile with cargo-audit
0.23.0 (warnings denied). Keep these checks enforced for Rust changes.
The first parser forbids unsafe code. Review input bounds, exact number
conversion, and failure cases; document dependency provenance and
repeatable performance evidence for parser changes. Exercise supported
feature sets and independently review unsafe invariants in any future crate
that permits unsafe code. Do not connect the
prototype to the operational worker without separate approval.

For every new language, add its pinned tools, CI checks, and stack-specific
review requirements with the first component.
