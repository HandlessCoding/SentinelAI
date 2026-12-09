# Sensor health assessment, local preview

The Traffic page shows ingestion worker health, not capture coverage. This
standalone preview tests a separate assessment on bundled synthetic inputs.
It does not change the production dashboard or monitoring endpoint.

The five-minute half-open window ends at the sample timestamp. Quiet requires
ordered, positive-length contiguous receipts covering that exact window for
one named observation point, with finalized output, zero observed drops and
zero rejected rows on each receipt, and zero accepted flows, alerts and
pending records for the same observation point and window. Missing bounds,
gaps, overlaps, cross-source evidence, unfinalized data and unknown loss
counters fail closed. Timestamps must round-trip as exact UTC ISO 8601 in
whole seconds or millisecond precision. Non-boolean readiness and invalid
receipt structures do not certify quiet. An explicit pending count is required: zero age is not
proof of no work. Counts are fixture inputs, not measurements. "Quiet"
describes only that observation point and window, never network-wide health.

The 30-second sample limit, 15-second heartbeat limit, and 5-second
processing delay limit are preview settings. A stale sample is inconclusive;
a stale heartbeat on a fresh sample indicates a worker that is not reporting,
not a network outage. Known excessive processing delay may be reported even
when capture coverage is unknown.

**Not operationally verified.** The existing monitoring endpoint counts rows
by ingestion time across sources and its findings are not model alerts.
Heartbeat and backlog bytes neither attest to continuous capture nor prove
that all records for an observation window are finalized and processed.
A future authorized observer must supply independently trusted per-source
receipts, align the clock/bounds and scoring pipeline, distinguish unknown
loss from measured zero, account for late and open flows, and reconcile
complete input against committed flow, alert and pending counts. Until then
neither zero rows nor a healthy worker can support a live quiet claim.

From the checkout’s `frontend` directory, run
`npm exec -- vite --config sensor-health-preview.vite.config.ts` and open
http://127.0.0.1:5194/sensor-health-preview.html. Stop it with Ctrl+C.
`node src/previews/sensor-health/check.mjs` exercises Edge desktop and mobile;
`npm test` runs the policy regressions and dashboard suite. The regular
production build does not load this preview or its fixtures.
