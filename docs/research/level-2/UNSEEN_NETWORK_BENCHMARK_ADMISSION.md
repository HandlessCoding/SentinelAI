# Unseen-network benchmark admission

**Offline preparation only.** The release-facing target is **at least 99%
attack recall and at most 1% false positives on each supported unseen
network**, with the same frozen pipeline and operating point. Earlier
development targets or pooled averages do not satisfy this gate.

## Qualify the source before scoring it

1. Record publisher, release, use rights, capture lineage, exporter version
   and settings, site/observation point, and recording dates. Exclude overlap
   with training, tuning, reused diagnostics and other evaluation claims.
   Different exports of one capture do not make independent networks.
2. Compare flow boundaries, initiator direction, payload versus IP bytes,
   duration units and missing-field semantics against the target extractor
   before evaluating a model. Keep captures and sensitive rows outside Git.
3. Document the label join at whole-connection level: distinct exact links,
   conflicts, duplicates, unmatched rows, class counts and total eligible
   flows. Do not treat background or unmatched observations as benign.
4. Classify each recording as mixed, reviewed benign-only, reviewed
   attack-only, or unusable. For development triage, use the existing
   screening floor of at least 1,000 reviewed flows per class and at least
   90% label coverage for a mixed recording. A floor is not evidence of
   statistical independence; single-class recordings report only the
   applicable metric and cannot pass both targets.
5. Freeze feature/extractor version, model artifact, cutoff, source
   partition, label rules, support thresholds and reporting rules before
   unsealing test results. For each network report both confusion-matrix
   denominators, label coverage, sensitivity to separate recordings and
   uncertainty accounting for within-recording dependence. Do not pool away
   any failing network or tune on evaluation results.

## Next offline work

Use documented aggregate receipts to shortlist candidate recordings without
scoring a model or reopening a reserved test. Start by identifying one
candidate with defensible flow semantics and independently adjudicated whole-
connection labels. A local parser regression pass is a prerequisite for
reliable comparisons, not proof that any dataset or detector qualifies.

## Screened development recording: York BCCC cloud DDoS

**Disposition: not admitted for mixed benchmark scoring.** The
[York University dataset page](https://www.yorku.ca/research/bccc/ucs-technical/cybersecurity-datasets-cds/cloud-ddos-attacks-bccc-cpacket-cloud-ddos-2024/)
describes the request-access 2024 York/cPacket release and labels for
NTLFlowLyzer flows. This does not verify labels for Zeek connections or
grant commercial or redistribution rights. The user supplied access for
project research; commercial use, publication of data or derivatives, and
redistribution were not verified from the public page.

The saved Tuesday, 19 December 2023, 30-minute TCP development window
contains 5,100 Zeek connection starts. The existing exact-cover receipt
accepted labels only when the publisher's matching fragments fully and
unanimously covered the native connection. It labeled 2,773 attack and
1,427 benign connections. This clears the preliminary class-count floor
but covers only 4,200 of 5,100 connections (82.35%). The missing 900 stay
unknown. Admission would require 4,590 verified labels, 390 more in this
window. Of the 900 unknowns, 827 lacked a unique matching packet range,
68 had ambiguous publisher rows, three lacked unanimous labels and two
failed exact coverage. This is not a random sample of the discarded
connections. Full feature parity and independence from model development
have not been established; this one cloud setup does not establish
generalization across networks.

Recomputed from the saved `target-qualification.json`,
`target-rejoin.json`, and `target-rejoin-diagnostics.json` aggregates.
No capture was reopened, no holdout was used, and no model was scored.
Keep this as development evidence rather than reporting accuracy from
the selected subset.

## Check a development receipt locally

Run `python -m verification.benchmark_admission < receipt.json` from the
repository root. The checker accepts aggregate development counts only.
Provide `partition: "development"` and a `counts` object containing
`eligible`, `benign`, `attack`, and `unknown`. These are counts of unique
whole connections after label reconciliation, not packet counts. The three
label buckets must sum to `eligible`. The input limit is 16 KiB.

In `review`, supply references to completed reviews of `rights`, `lineage`,
`independence`, `feature_parity`, and `label_join`; omit unresolved fields.
Do not submit holdout receipts, raw records or private identifiers. The
checker validates counts and reference presence, not the underlying evidence.
A result of `review_required` (exit 0) means only that the receipt passed
mechanical screening and still requires review. It never grants permission
to score. `screened_out` (exit 1) lists unmet checks; invalid, ambiguous or
oversized JSON is rejected at exit 2.

## Independent-source candidate triage

Aggregate receipts only; these are decisions about whether the existing
evidence supports a benchmark, not conclusions about all files in a dataset.

| Candidate | Observed in saved development receipt | Disposition |
| --- | --- | --- |
| LITNET-2020 UDP export | 630,124 exported rows in six mixed-label minutes: 536,541 code 0 and 93,583 code 1. | Not comparable to the current sensor. The [publisher's research paper](https://www.mdpi.com/2079-9292/9/5/800) documents anonymized NetFlow v9 data, not a matching packet capture. There is no verified Zeek whole-connection denominator, positional label join, or feature parity. Archive rights are not established by the paper's statement that the files can be downloaded. |
| Wien expanded A2 prefix | 138,045 unique pairings out of 147,122 eligible packet rows; all 147,256 publisher packet labels in the reported prefix were positive. | Packet pairing is not connection-level truth, and the prefix cannot measure false alarms. |
| Gotham processed exports | Two saved samples had both labels within some minutes, but rows and class counts are at packet granularity. | Cannot count those packets as independent labeled connections; no verified whole-connection labels or coverage in the saved receipt. |

Do not enter export row counts into the receipt checker as if they were
verified connections. A source with native whole-connection labels or a
verified join to a matching capture is a better next candidate than another
large export alone. No scores or model changes were made.

## Report observed results without pooling networks

The offline `verification.benchmark_scorecard.summarize` helper takes a
frozen network roster and already aggregated true/false positive/negative
counts. It keeps each network's counts and exact rates separate and identifies
the weakest measured networks (including ties). A missing network or class
does not meet both observed targets. The 99% recall and 1% false-positive
limits are inclusive and checked before any rounding.

This helper reports observed rates only. It does not establish source
admission, prove the same model and cutoff were used everywhere, account for
unknown labels in the counts, compute recording-aware uncertainty, or
authorize model promotion. Keep provenance, unknown label and coverage
counts, and results by recording alongside the scorecard. Zero observed
errors are not proof of zero error risk. Do not claim the targets generalize
until independent evidence supports that claim.
