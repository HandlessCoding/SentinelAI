# Local test-website acceptance

**Scope:** One loopback test website, synthetic records, two seeded company workspaces,
disposable PostgreSQL 16.15, Chromium, and a controlled database-backed inbox.
No production account, traffic, email provider, deployment, model or cutoff change.

## Acceptance record

1. **Grouping:** 200 same-group records appeared as one alert with 200 distinct
   linked events. An unrelated successful request did not join it. An actual
   API restart and replay of both batches did not duplicate the result.
2. **Visibility and notices:** Measured browser visibility without manual refresh.
   A controlled inbox failure left the alert visible and survived restart;
   local retry produced one evidence-free notice with a signed-in alert link.
   A test-aged heartbeat displayed Delayed without removing the alert.
3. **Analyst review:** Opening the alert created no case. The analyst explicitly
   chose Other / Unknown, approved the redacted summary, and reviewed a report
   with Unknown impact. The case retained its reviewed report after reload.
4. **Isolation:** The trainee could record a note but could not approve a
   disposition or access the case actions. The second workspace was denied
   access to the first report through either workspace ID. Scoped API tests
   also cover evidence, role changes, source credentials and the local inbox.
5. **Reviewer policy:** One reviewer and duplicate votes left the action pending.
   Two different eligible reviewers completed it. API tests cover proposal
   replacement, revocation, concurrent approvals and the single audited
   completion. An early linked case close was rejected.
6. **Minimization:** Harmless dummy secret fields did not appear in the observed
   API, dashboard, report aggregate or inbox. The original fixture server logs
   contained no dummy marker. Ingestion tests verify the allowlisted stored
   fields and denial after token revocation.
7. **Measurement:** The five synthetic scenarios below were labeled before
   the acceptance run, not inferred from the alerts.

| Scenario | Reference | Result |
| --- | --- | --- |
| 200 related sign-in failures | Incident | One grouped alert |
| Account lock records, separate window | Incident | One alert |
| Application event outside the sign-in rule | Incident | No alert |
| Planned routine sign-in failures | Benign | Alert → reviewed false-positive case |
| Successful home request | Benign | No alert |

**Result:** Two of three fixture incidents caught, one missed, and one false
investigation among two benign scenarios. The two first-alert latencies were
2.485 s and 2.324 s from batch submission to observed browser alert, including
the local ingestion path and polling. Growth from 100 to 200 linked events
became visible in 2.451 s. This is a two-point local measurement, not a service
guarantee. There were zero observed live site-days, so a false-investigations
per site-day rate cannot be estimated. The fixtures do not validate the
separate network target of at least 99% detection and at most 1% false
positives per supported unseen network.

## Regression and release limits

- All 27 company workspace/website Python tests passed, including migration
  and endpoint checks in the full run, along with 75 frontend tests and
  frontend lint, typecheck and build.
- Full Python discovery: 426 tests, 410 passed, 13 skipped, three errors.
  All errors reproduced on the unchanged baseline in the independent Zeek
  parser reference: its mapped IPv6 output differs from the fixed expected
  form in this runtime. This is not a green full suite.
- Python lock freshness and local Python dependency consistency passed.
  No dependencies changed. Full pinned CI and network advisory scanning
  were not run. The fixture's local sign-in and inbox are not hosted services.

The local harness preserves the predeclared scenario manifest, browser trace,
timing receipt, and suite results. Do not use production accounts, capture
registries or model files to rerun this localhost acceptance.
