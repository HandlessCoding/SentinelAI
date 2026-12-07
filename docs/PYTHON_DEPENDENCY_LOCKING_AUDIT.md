# Python dependency locking audit

Baseline: SentinelAI `8b41bb7`, CPython 3.12.3, pip 26.3.
The normal install pins 16 direct packages across the backend, ML baseline,
and development requirements. It does not lock the full transitive graph or
require wheel hashes. The separately verified G37 sensor wheelhouse covers
a narrower Linux workload and is not a lock for this environment.

## Observed installs

Compared the existing Windows development environment to the
[Ubuntu 24.04 CI installation receipts](https://github.com/HandlessCoding/SentinelAI/actions/runs/47927948663)
on the baseline commit. All direct versions agreed, and `pip check`
passed on both. That verifies dependency compatibility, not identical
resolution. Seven shared transitive packages had different versions:

| Package | Windows development venv | Ubuntu CI |
| --- | --- | --- |
| idna | 3.20 | 3.21 |
| opentelemetry-api | 1.45.2 | 1.46.1 |
| charset-normalizer | 3.5.2 | 3.5.3 |
| cyclonedx-python-lib | 11.12.0 | 11.14.0 |
| filelock | 4.3.0 | 4.3.3 |
| packaging | 26.3 | 26.4 |
| platformdirs | 4.14.8 | 4.14.9 |

These snapshots were installed at different times; the table does not
attribute drift to the OS. A genuine platform difference is `tzdata`:
Psycopg's installed metadata explicitly requires it on Windows. Unrelated
packages in the existing Windows venv were excluded from the comparison.

A fresh Windows x64 install using the same pip and the same two install
commands succeeded. It agreed with Ubuntu CI for all 56 shared packages
(excluding pip itself), with only Windows-required tzdata (2026.6) added.
The fresh install also passed pip check. The seven older versions are
existing-environment drift, not a reproduced Windows-vs-Ubuntu conflict.

## Implementation and clean-install verification

The [platform lockfiles and install guide](../requirements-locks/README.md)
cover a runtime profile and a development profile for each x64 target,
plus a shared hash for pip 26.3. The runtime profiles pin 31 Windows
packages and 30 Linux packages; development adds the same 26 packages
on each platform. Existing direct pins and all 56 shared versions were
preserved. Only Windows adds tzdata.

- **Windows x64, CPython 3.12.3:** installed both profiles from downloaded
  wheels with SHA-256 enforcement in a disposable environment. Dependency
  consistency, native imports, and 16 focused tests passed. pip rejected
  a deliberately wrong hash. The dependency audit found no known issues.
- **Linux x64, Debian 13, CPython 3.12.16:** installed the exact Ubuntu-targeted
  runtime and development locks from PyPI with SHA-256 enforcement.
  Dependency consistency and compiled Python/PostgreSQL imports passed.
  The dependency audit found no known issues.

- **Ubuntu x64, Ubuntu Base 24.04.5, CPython 3.12.3:** verified the
  Canonical image checksum and used signed Ubuntu packages for Python.
  Hash-checked pip bootstrap, clean runtime and development installs,
  pip dependency checks, and native Python/PostgreSQL imports passed.
  The dependency audit found no known issues.

The local CI patch uses the target locks in the Ubuntu Python, benchmark,
and typing jobs, and adds a Windows lock smoke check. It retains the
existing Ubuntu dependency audit and required job names. The freshness
check compares the requirement inputs and locks against a reviewed
snapshot. Existing requirement versions, branch settings, and production
were unchanged. Hosted GitHub Actions has not run this patch.
