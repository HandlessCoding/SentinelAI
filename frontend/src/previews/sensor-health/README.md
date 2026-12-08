# Sensor health assessment, local preview

The existing Traffic page already lists ingestion status, pending bytes, errors,
last successful update, and last flow. This preview does not replace or duplicate
that monitoring endpoint. It demos how a higher-level assessment might distinguish
**zero alerts while flows are arriving**, **verified quiet**, **processing lag**,
**a missing heartbeat**, and **insufficient evidence**.

All inputs are in-memory synthetic samples at a fixed UTC instant. The preview
compares sample age, heartbeat age, measured processing delay, input readiness, and
a full five-minute observation window with known flow and alert counts. The policy
uses strict greater-than comparisons: 30 s to flag stale observations, 15 s for
the heartbeat (mirrors the worker health freshness check), and 5 s for processing
delay (inspired by the G37 normal-load lab bound, not a production target).
Heartbeat age is evaluated at sample time so an older, otherwise usable sample
does not manufacture evidence of a disconnect. A stale/missing/inconsistent
sample cannot confirm a disconnect. A stale heartbeat
in a fresh sample indicates a disconnected worker, not proof of a network outage.
Known lag takes priority over an incomplete flow-count window; unknown readiness
or delay remains inconclusive. For this preview, processing delay is the age of
the oldest known pending complete record, or zero only when no work is pending.
Quiet requires complete zero-flow and zero-alert evidence plus zero pending work.

Alternatives rejected for the preview: last flow or zero alerts alone (cannot
distinguish an idle link from lost data); pending bytes alone (does not measure
the age of pending data); live endpoint expansion (the current backend doesn't
provide all required timing and coverage evidence). Production thresholds and
coverage semantics, including scoring versus rule findings, need separate approval
and validation. No real sensors, ingestion, database changes, or model changes.

From the checkout's `frontend` directory, run
`npm exec -- vite --config sensor-health-preview.vite.config.ts` and open
http://127.0.0.1:5194/sensor-health-preview.html. Stop it with Ctrl+C.
With the preview running, `node src/previews/sensor-health/check.mjs` runs the
desktop/mobile Edge smoke. `npm test` runs the policy regressions and dashboard
suite. The regular production build has no preview entry or fixture imports.
