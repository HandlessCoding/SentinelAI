# Resumable CSV release and recovery runbook

**Hold production.** This runbook records the rehearsal and the criteria
for a separately approved release. It does not enable resumable uploads.

## Evidence and remaining release gates

A disposable PostgreSQL 18 rehearsal with synthetic rows verified:

- Updating from migration `0006_alert_explanations` to
  `0007_upload_checkpoint` preserved the legacy upload result.
- After an interrupted worker transaction, all six synthetic records were
  scored once and the three expected findings were saved. Replaying an
  accepted chunk did not duplicate it.
- A separate full backup restore recovered the pre-upgrade alert and
  finding. The previous API started against the restored database with
  uploads disabled. The upload created after the backup was not present.

The rehearsal did not measure production restore time, prove production
backup access or retention, or validate the hosted API/worker rollout.
Before scheduling a window:

1. Verify the database identity and schema revision, the deployed API and
   worker revisions, and who can create, read, and restore backups. Confirm
   retention, encryption, and access to the previous release artifacts.
2. Restore a representative, approved backup into an isolated target.
   Record elapsed time through application startup and signed-in checks,
   not just restore command duration. Do not extrapolate from the tiny
   synthetic rehearsal. Agree on how much downtime and data loss is
   acceptable before setting the window.
3. Confirm the write pause and rollback owner. Pause affected writes before
   the final backup and verify the recovery point. Do not copy live data
   outside approved storage or connect the test target to production.

## Release checks, after separate approval

Stop new uploads, drain or record unfinished jobs, and stop the old API
and worker. Take and verify the final backup. Verify the expected starting
revision before applying migration `0007`. Start the matching API and
worker, keeping uploads disabled until baseline health and signed-in
read checks pass. Never run mixed worker versions.

For an approved functional smoke, verify that one authorized operator can
resume an interrupted upload without skipped rows or duplicate findings,
and that persisted alerts and investigations are still readable. Stop
rather than proceed if the backup cannot be verified, worker versions
are mixed, migration fails, or correctness checks fail.

## Recovery decision

Keep uploads disabled and stop the matching worker at the first failure.
Choose a recovery action based on verified state:

- **Schema downgrade:** reverses the shape change, not the data changes.
  It cannot restore dropped raw rows, discarded chunks, or omitted normal
  results. Reconcile unfinished jobs before any old worker restarts.
- **Backup restore:** recover to a separate database first, verify the
  prior backend and pre-upgrade findings, and only then consider cutover.
  The restore will not contain work written after the recovery point.
  Preserve or reconcile any newer work before choosing that option.

Keep dumps, production identifiers, credentials, and private verification
evidence outside Git. See [the dashboard's development workflow](DASHBOARD_SETUP.md).
