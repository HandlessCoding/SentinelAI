# Overview queue benchmark (2026-12-05)

This is local application performance evidence, not detector validation or a
production load test. Tested Overview commit `4f81a86` against the fetch-all
Overview behavior from `3054dd8`. The underlying `GET /alerts/page` route is
unchanged between these commits.

The dashboard uses the legacy alert list when its hosted API lacks the new
read endpoints. The benchmark measures the new API path.

| Synthetic alerts | Fetch all median (min–max) | Summary median (min–max) | Requests (old → new) | JSON bytes (old → new) |
| ---: | ---: | ---: | ---: | ---: |
| 10,000 | 2184.24 ms (2038.74–2371.41) | 40.97 ms (34.96–46.97) | 100 → 1 | 3,168,471 → 2,024 |
| 50,000 | 21161.48 ms (20702.62–23436.55) | 126.91 ms (105.27–151.84) | 500 → 1 | 15,843,153 → 2,025 |

## Method and verification

- Same disposable, loopback-only PostgreSQL 18.7 cluster on Windows, with the
  app's alert, incident, and batch table definitions. No application database,
  model, production environment, or benchmark dataset was accessed.
- Each queue used deterministic 50-alert batches with timestamp ties and dates
  inside and outside the fixed seven-day window, including a zero-count day.
  Multiple alerts link to the same incident, and one incident has no alerts.
- Both paths execute the same FastAPI router through TestClient against the
  same database. Fetch-all traverses cursor pages of 100, decodes the JSON,
  and calculates the old browser's summary in Python. The candidate calls
  `GET /overview` once and decodes its JSON. Warmed both paths once, then ran
  10 timed samples each per size, alternating order without concurrent writes.
- All timed samples matched total and unreviewed alerts, distinct active and
  resolved linked incidents, all seven bucket counts, and the five newest
  alert records in order. Response sizes are summed uncompressed JSON bodies.
- Timing includes routing, database work, serialization, and client decode
  and aggregation as applicable. It excludes real HTTP transport, browser
  rendering, authentication, and concurrent load. Do not treat it as a
  production latency target or estimate.
- The exact Windows harness is retained locally in
  `artifacts/overview-benchmark-20261205/benchmark.py` (git-ignored). From this
  checkout's root, run it with the project Python environment and local
  PostgreSQL 18 binaries. It verifies the disposable database identity before
  seeding and stops the temporary cluster at the end.
