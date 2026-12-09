# Project status and roadmap

## Implemented and verified capabilities

- Level 1 scores prepared UNSW-NB15 records, persists suspected-attack alerts,
  and supports incident review and analyst notes in a local dashboard.
- The frozen 48-tree forest was evaluated at threshold 0.5. The official test
  measured 99.35% attack recall and a 32.81% false-positive rate. Live traffic
  compatibility and operational alert burden remain unvalidated.
  [Official evaluation](FINAL_MODEL_EVALUATION.md)
- Level 2 research established dataset cataloguing, quality/overlap checks,
  a provenance-aware registry, and real Zeek feature extraction. G27 collected
  16 verified benign flows in four sessions using one isolated VM pair.
  [Research archive](research/README.md) · [Collection results](research/lab/LEVEL_2_G27_BENIGN_COLLECTION.md)
- G30 added offline Zeek import. G36 added continuous ingestion, checkpoint
  recovery, and source health in Network Traffic. Recorded replay verified
  this path. The later isolated benign pilot is documented below.
  [G36 replay verification](LAB_GUIDE.md#g36-continuous-replay-verification)

- Overview reads alert totals, distinct linked incidents, the seven-day
  trend, and recent alerts through one summary request. The alert queue uses
  stable cursors and loads further pages on demand. Neither changes detection.
  [Local queue benchmark](OVERVIEW_BENCHMARK.md)
  [Dashboard workflows](DASHBOARD_SETUP.md#dashboard-workflows)
- New supported alerts persist score explanations. A signed-in dashboard check
  confirmed an explanation is available on a new alert; older alerts show
  **Explanation unavailable** and are not backfilled. Scores and thresholds
  are unchanged. [Design decision](adr/0003-persist-alert-explanation-summaries.md)

## Current milestone and next step

**Offline development setup is complete.** SentinelAI-Ubuntu-Final
demonstrated offline PostgreSQL and Zeek setup, Python application startup,
migrations, health, and synthetic ingestion with restart persistence and
duplicate replay protection. A fresh v4 installation and a backup restore
passed on separate offline guests. Native live detection remains unverified.
[Milestone evidence](G37_OFFLINE_PROVISIONING.md)

**G38 development verification passed.** The merged regression passed in
hosted CI and on the installed Ubuntu guest with offline browser tooling.
The guest test exercised the worker, PostgreSQL, API, dashboard, restart, and
duplicate replay.

**Pilot sensor rehearsal passed on November 26, 2026.** A fresh Ubuntu sensor
and its separate offline rehearsal copy both accepted console login. The copy
matched the clean package baseline. The simulated APT transaction showed five
upgrades, 15 installs, and zero removals or downgrades. The actual offline
install passed native Zeek, loopback PostgreSQL, restart, and duplicate replay
checks. The exact merged G38 source passed 11 targeted checks on the copy.

The passive live pilot passed on December 2, 2026. The two isolated guests
completed the approved benign workload. The sensor reconciled live capture
with packet evidence, recovered all nine combined flows, and counted the
duplicate replay. The offline sensor-to-dashboard handoff also passed with
those nine flows. G37 is complete: the lab pilot and dashboard handoff were
merged in [PR #18](https://github.com/HandlessCoding/SentinelAI/pull/18).
This verifies the benign lab workflow, not live detection performance.
[Pilot attempt evidence](G37_OFFLINE_PROVISIONING.md#replacement-pair-pilot-verification)
[Regression workflow](RELIABILITY_TESTING.md) · [Sensor pilot gates](adr/0002-g37-sensor-local-postgresql.md)

**Backlog-aware Python pacing is merged and verified offline.**
[PR #27](https://github.com/HandlessCoding/SentinelAI/pull/27) shortens the pause
only after committed progress on a ready connected-sensor source with unread
bytes. Idle pacing, recorded replay, checkpoint semantics, and the database
schema are unchanged. On December 5, 2026, one matched synthetic comparison on
Ubuntu 24.04.5 with disposable PostgreSQL 16.15 reduced the 25,000-line burst
drain time from 81.067 s to 60.966 s (33.0% higher committed throughput). Both
arms matched all 25,297 expected committed flows across the steady and burst
phases, with no duplicates. At 200 input lines/s, observed p95 commit latency
was 1.030 s before and 1.092 s after. Of 38 local regression checks, 36 passed
and two authorized-recording checks were skipped. This verifies the merged
worker for one offline synthetic workload, not live detection, production
capacity, or readiness to deploy. The production worker was not rolled out.
[Worker pacing and verification](RELIABILITY_TESTING.md#continuous-worker-batch-pacing)

## Deferred research

**G28 physical-environment validation is deferred.** Preflight confirmed the
G26 sensor/client VM pair on one physical host and the original `sensor-lab0`
observation point. Independent hardware is unavailable. The protocol below
remains available for a future authorized session, for example on two loaned
university lab machines with the lab owner's written permission.

Use two separately provisioned Linux machines joined by a dedicated Ethernet
cable with no uplink. One runs the client. The other runs the service and
records at its physical lab-interface ingress, matching G27's observation
role. Confirm ownership, authorized interfaces and services, offline software
availability, and capture storage on D:. Keep other network interfaces and
forwarding disabled. Verify local routes and peer connectivity before opening
the recorder. [Lab isolation and collection guide](LAB_GUIDE.md)

Repeat the G27 pilot with the same workload, seed, protocol mix, extractor,
and Zeek version. Use fresh capture and session IDs and confirmed device,
environment, and observation-point IDs. The G27 audit hardcodes its original
lineage. Before collection, validate a new profile for those IDs while
preserving the existing registry schema, label rules, and G27 audit results.
Preserve the PCAP, Zeek logs and receipt, both application logs, timestamps,
recorder diagnostics, and authorization record with their checksums. Keep
ambiguous flows `unknown`. [Frozen pilot plan](../examples/lab_benign_pilot.json)

| Comparison | Verified G27 pilot | Check on the independent pilot |
| --- | --- | --- |
| Feature completeness | Duration and directional counters present on all three flows. `service` absent on the fixture UDP flow. | Compare missing and invalid fields by transport. Require duration and both directional packet and byte counters. Report optional fields separately. |
| Protocol behavior | Two TCP flows, one UDP flow, five completed transactions. | Require the planned flow and transaction counts. Compare service, connection state, history, duration, packets, and bytes by transport. |
| Capture quality | Tcpdump and Zeek both accounted for 36 packets, with zero kernel drops. | Require zero kernel drops and matching counts within the new capture. Report cross-environment changes in packet counts and exact feature overlap. |
| Labeling consistency | All three flows reviewed as benign from matching client and service evidence. | Require matching transaction IDs, lengths, payload hashes, and capture time bounds. Report benign and unknown counts. |

Approval is needed for the named hardware and recording scope, and any software
installation or network changes required for that setup. A failed isolation,
capture, or evidence check blocks expansion. The comparison is pending a
verified independent recording. One matched benign pilot can measure feature
portability for this workload. It cannot establish detection performance or
false-positive rates. [G27 baseline](research/lab/LEVEL_2_G27_BENIGN_COLLECTION.md#verified-recordings)

G29 has one verified benign control. Live attack collection is **BLOCKED**
with zero real attack flows. A real positive pilot needs independently reviewed client,
service, and packet evidence. Keep synthetic fixtures outside cohort coverage.
[G29 checks](LAB_GUIDE.md#matched-control-and-label-validation)

G30 adds offline import and dashboard triage for reviewed Zeek captures.
The G29 control imports as three reviewed benign flows, with zero rule
findings. G31 audits five G27 and G29 sessions and adds GitHub regression
checks. Reviewed positive coverage and independent environments are still
unavailable. A future audit needs prespecified, independently annotated
captures with both classes across different environments.
[Offline traffic workflow](LAB_GUIDE.md#triage-recorded-flows-in-sentinelai)

G32 compares experimental models and operating points on group-separated
subsets of the official UNSW-NB15 training CSV. The results describe
within-dataset development and leave live flow validation pending.
[G32 development protocol](research/level-2/LEVEL_2_EXPERIMENTAL_BASELINE.md#g32-unsw-nb15-development-restart)

Later offline validation found that the stronger candidates did not retain the
under-1% false-positive target across independent recording conditions. The
next step is a second compatible benign-only recording and a frozen-model
replay, not a threshold or production change.
[Recording-separated results and gate](research/level-2/RECORDING_VALIDATION_2026-12-09.md)

Further Level 2 work depends on enough independently reviewed benign and
positive captures, frozen device/session cohorts, and the prespecified
coverage requirements. Multiclass detection and additional dataset validation
remain blocked on suitable evidence. Broader network-log integration remains
planned. Check feature parity before transferring a model between exporters
or integrating it into the dashboard. [Capture evaluation gates](research/level-2/LEVEL_2_CAPTURE_DATA_STRATEGY.md#feasibility-gates-before-fitting)

### Next development milestones

1. Keep the [Rust Zeek parser](RUST_ZEEK_PARSER.md) offline-only. The standalone
   synthetic parser benchmark does not measure end-to-end ingestion. A separate
   synthetic Python pipeline diagnostic estimated only about 4.4% throughput
   headroom from removing all measured row preparation, below the 20% target
   for a lab adapter. No adapter was built. Revisit only if a representative
   workload shows parsing is a bottleneck.
2. Resume multiclass work only after verifying independently labeled flow data,
   sufficient class support, and independent evaluation splits. Keep the binary
   detector and its frozen evaluation separate.

Each milestone still follows the approval stages in [AGENTS.md](../AGENTS.md).

## Active stretch goal: Analyst-facing file triage

This is a separate defensive investigation track, approved for planning.
It does not change the network detector, its thresholds, or the frozen
benchmark. The [optional local reporter](https://github.com/HandlessCoding/SentinelAI/pull/50)
and [explicit flagged-fixture checks](https://github.com/HandlessCoding/SentinelAI/pull/53)
are merged for the bounded offline workflow. They do not establish a live
file scanner, arbitrary-file analysis, or automatic action.

1. **Prove the offline reporting workflow.** Start with a small set of harmless
   binaries with known behavior. Use capa to identify candidate capabilities
   and Ghidra to check the supporting static evidence. The analyst explicitly
   starts each offline check on a selected local file. Evaluate REA using an
   agent the analyst connects; SentinelAI does not provide a default agent.
   If no agent is connected, show the local tool findings and mark REA
   reporting unavailable. The reporting integration receives only the
   approved, minimized evidence for the selected file. Treat evidence as
   data, not instructions. Do not run files or grant the reporting integration
   shell, monitoring, or network access.
2. **Verify the report against known behavior.** For each claim, distinguish
   what was observed, what is inferred, and what remains inconclusive. Include
   reviewable evidence references and the limits of static analysis. A capability
   match is not a malware verdict or proof that a behavior occurred. The first
   milestone passes only when reports match the known fixture behavior, avoid
   unsupported claims, and make uncertainty clear enough for an analyst to decide
   whether to escalate.
3. **Review the analyst controls before any live integration.** The future
   live-monitoring entry point is a Run file checks button on a flagged alert
   with a verified, authorized file association. If there is no file, show that
   checks are unavailable. Never launch file tools merely because an alert
   fires, scan all traffic, or collect files automatically. The explicit
   offline action and analyst-connected REA agent follow the same consent model.
   The first milestone is still a local report; live integration, case
   attachment, additional scanners, sample execution, external uploads,
   automated response, and hosted deployment are outside its scope.

Follow the [major milestone approval stages](../AGENTS.md#major-milestone-workflow)
and [security and data handling rules](../AGENTS.md#security-and-data-handling).

## Engineering follow-up

The [G36.5 codebase audit](G36_5_CODEBASE_AUDIT.md) records the review that
preceded the G37 offline work. Use [coding standards](CODING_STANDARDS.md)
and the [major milestone workflow](../AGENTS.md#major-milestone-workflow)
for future changes.

Agree on a repository license.
Cross-platform dependency locking remains a separate engineering follow-up. [Engineering review](G27_5_ENGINEERING_REVIEW.md)
