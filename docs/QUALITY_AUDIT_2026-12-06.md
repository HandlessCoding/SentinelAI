# Repository quality audit: December 6, 2026

Baseline: [d992d51](https://github.com/HandlessCoding/SentinelAI/commit/d992d5143c01eb40b382e204d8dbf4ceb895efdf).
Scope: tracked source and docs, repository checks, and GitHub's available CI
records. Production services, private evidence, and the frozen evaluation
were not part of the audit.

## Merged history

- PRs #1 through #3 have no recorded checks and precede the addition of
  regression CI in [PR #4](https://github.com/HandlessCoding/SentinelAI/pull/4).
  This is missing evidence, not a passing or failing result.
- All 28 final PR heads from #4 through #31 have passing recorded checks.
  The checks with completion timestamps finished before their merges. No
  failed GitHub Actions run was found on a final merged head or on main.
- Eight intermediate commits with failed runs remain in main's ancestry.
  Their fixes landed with the corresponding final PR heads. Old run results
  are historical evidence; do not rewrite main or rerun vulnerable
  snapshots to make the history appear green.

| Intermediate commits | Recorded failure | Corrective evidence |
| --- | --- | --- |
| 169f318, 0ad61a3 | Hosted Python tests expected an unpublished model package. | [PR #4](https://github.com/HandlessCoding/SentinelAI/pull/4) and [PR #11](https://github.com/HandlessCoding/SentinelAI/pull/11) made the relevant tests independent of the private model. |
| 0075782 | Browser accessibility check found visible text and accessible names did not match. | [PR #14](https://github.com/HandlessCoding/SentinelAI/pull/14) corrected the browser and accessibility findings. |
| 9e62423, f51800d | Browser suite tested keyboard focus before the dashboard loaded, then expected garbled CSV confirmation text. | [PR #19](https://github.com/HandlessCoding/SentinelAI/pull/19) corrected the readiness wait and preserved UTF-8 text. |
| b196713, fad9387, 62fd5bc | JavaScript dependency advisory gate rejected an older lockfile. | The final [PR #18](https://github.com/HandlessCoding/SentinelAI/pull/18) and [PR #24](https://github.com/HandlessCoding/SentinelAI/pull/24) heads passed; #24 pins patched cross-spawn 7.1.1. |

Both [regression](https://github.com/HandlessCoding/SentinelAI/actions/runs/47545781704)
and [Rust](https://github.com/HandlessCoding/SentinelAI/actions/runs/47545781732)
workflows passed on the audit baseline. A green workflow is not evidence that
its report-only checks are enforced. GitHub returned no effective branch rules
for main. Keep manual exact-head verification until the owner configures a
ruleset requiring pull requests and the intended checks. Do not mark the
report-only synthetic benchmark as a required performance gate.

## Quality corrections

- Share later-page request state across Alerts and Incidents. Keep retry,
  cursor-loop protection, row order and deduplication, cancellation, and
  queue-specific presentation. Existing API compatibility paths and
  experimental upload support remain in place.
- Keep the two Prettier-checked files at LF on Windows and Linux. Windows
  Git checkouts previously changed them to CRLF without changing Git blobs.
- Resolve [the low-severity minimatch advisory](https://github.com/advisories/GHSA-3924-r96c-gp9w)
  by updating only the nested development dependency from 11.0.9 to 11.0.10.
- Fix a stale roadmap anchor and record the signed-in alert explanation
  confirmation. Keep published research and verification records intact.

See [coding standards](CODING_STANDARDS.md) for existing report-only checks
and [reliability testing](RELIABILITY_TESTING.md) for verification scope.
