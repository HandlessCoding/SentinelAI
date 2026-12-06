# SentinelAI coding standards

Use the [glossary](../GLOSSARY.md) in UI copy, documentation, and new code.
Preserve established serialized names, migrations, and research fingerprints.
Keep review focused on correctness, recovery, compatibility, security, and
testable behavior. Update this guide, the pins, and CI when the stack changes.

## Power of Ten reliability principles

Follow the applicable principles in Gerard Holzmann's
[Power of Ten](https://spinroot.com/gerard/pdf/Power_of_Ten.pdf) for new or
changed production code. The original rules target safety-critical C; this
project does not claim literal compliance across Python, TypeScript and Rust.
When a rule needs adaptation, document the reason, the actual guarantee, and
the test or review that checks it. Do not claim a resource bound without
identifying the unit being bounded.

1. Prefer direct control flow; avoid recursion or hidden dispatch where they
   make a boundary hard to verify.
2. Bound work per request, chunk, transaction, and retry. Long-running
   services need a clear stop condition and bounded units of work; note
   what remains dependent on input size, I/O, or an operational deadline.
3. Cap live buffers and collections at the point that retains data. Prefer
   reuse and incremental processing. Runtime allocation is expected in the
   current stacks; do not call a byte or row cap a heap bound.
4. Keep functions small and focused. Treat roughly 60 lines as a review
   trigger, not a mechanical limit across languages or layout styles.
5. Check meaningful invariants and define the failure outcome. For
   nontrivial functions, use the paper's two checks per function on average
   as a review target, not a quota. Check independent assumptions when they
   exist rather than duplicating checks. Use runtime checks for correctness
   boundaries, not Python `assert` when the check must survive optimized
   execution.
6. Keep state in the smallest practical scope and make its owner clear.
7. Validate inputs at the boundary and handle meaningful return values,
   errors, cancellation, and partial failures.
8. Keep macros and conditional code simple. Treat feature flags as distinct
   supported paths and test the relevant enabled and disabled states.
9. Avoid unnecessary low-level indirection and unsafe code. Review any
   proposed unsafe or native boundary separately.
10. Run the required compiler, lint, type, and test checks. Do not turn a
    failing diagnostic into an advisory or weaken a required check to pass review.

For ingest changes, test the bound and one over it, and verify cancellation
or interruption if it can leave partial work. A bound on each resumable
CSV request must not impose the ordinary preview's whole-file cap on the
resumable workflow. See the [repository audit](POWER_OF_TEN_AUDIT.md) for
current evidence and open deviations.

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
& .\.venv\Scripts\python.exe -m ruff check --select C901 backend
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
npm.cmd audit --audit-level=info
```

## Required checks and benchmark observations

Pull requests must pass the required checks against current main. The Python
dependency audit checks the installed tree, including transitive dependencies,
and fails on an advisory or an audit error. Pyright standard mode checks the
database, request limits, and batch processing. Exact-duplication scanning
allows no reported clones of at least 6 lines and 50 tokens in backend and
frontend production sources. Benchmark setup and correctness assertions must
pass; timings are observations, not pass/fail budgets.

Backend and frontend complexity, React exhaustive dependencies, and other
configured lint/type diagnostics are blocking. Do not remove a reload
trigger without verifying refresh behavior. Benchmark timing measurements
do not have a pass threshold; setup failures and failed correctness checks
remain blocking.

From the repository root after installing both dependency sets, run the scoped
Pyright and duplication checks locally using the lockfile tools.

~~~~powershell
& .\frontend\node_modules\.bin\pyright.cmd --warnings --pythonpath .\.venv\Scripts\python.exe
& .\frontend\node_modules\.bin\jscpd.cmd --min-lines 6 --min-tokens 50 --threshold 0 --format python,typescript,tsx --ignore '**/*.test.ts,**/*.test.tsx,**/__pycache__/**' --fail-on-empty --no-colors --no-tips backend frontend/src
~~~~

JavaScript dependency advisories fail CI at every reported severity.
Gitleaks scans checked-out commit history,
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
