# Persist bounded explanations for new alerts

**Accepted for local development on 2026-12-05.** Production and shadow rollout
are separate decisions.

The analyst needs to reopen an alert and see what moved its model score.
Persist a versioned summary alongside each newly scored alert in the same
transaction. Include a reference probability, up to four signed feature
contributions, and the combined remainder. Group transformed columns by their
original predictor. This decomposes the forest's score but is neither causal
evidence nor a cross-model importance measure.

Keep original feature values, categories, and split details out of the summary.
Return it only from signed-in alert detail, not the alert list, Overview,
prediction response, or incident export. Alerts with no usable summary remain
fully triageable. Do not backfill, retrain, or change thresholds.

On-demand explanation would require retaining inputs or resubmitting them to the
exact scoring pipeline; neither is needed here. Keeping summaries in their own
table also keeps the queue's existing query and payload unchanged.

Verify parity against the unchanged probability, deterministic grouping, the
signed-in Analyze-to-Alert workflow, migration, retry, and legacy behavior.
During rollout migrate before enabling the new API. If computation fails,
save the alert without a summary. A database write failure rolls back the
whole batch under the existing transaction contract. Reverting the application
does not require dropping the table; dropping it would lose the summaries.

## Local verification

The signed-in dashboard saved and reopened a synthetic alert in Edge against
disposable PostgreSQL 18.7 using the SHA-pinned model. Focused backend and
frontend regressions passed. Explanation computation for 100 bundled synthetic
positives had a 66.4 ms median and 105.2 ms maximum over 15 timed local runs.
This measures attribution only, not request latency or live detector quality.
