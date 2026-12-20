# Phase 1 paired evidence audit

**Review checkpoint remains closed.** No source has a complete reviewed event ledger. Running `reconcile_events([], [])` with the current approved input returned no proposal. Zero rows are certified. The 14,000,000 training minimum has no upper limit. AWS and related releases remain reserved. No prior role was changed. No fitting, calibration, scoring or production action occurred.

The [earlier capacity calculation](PHASE1_QUALIFICATION.md) remains a historical relaxation. Its CTU counts precede the paired check. Do not add the numbers below to it. The screens measure overlapping properties of records.

**Volume sensitivity.** Remove ToN from the earlier seven-source table and substitute the paired CTU counts. Even retaining every other provisional row in that table yields only 11,890,616, a shortfall of at least 2,109,384 before balancing or withholding any groups. This ceiling applies only to those six sources and assumptions. It excludes Unraveled and the other new screens. The certified shortfall remains 14,000,000.

## Why a split cannot be issued

| Required check | Evidence and decision |
|---|---|
| Second infiltration method | The only candidate with initial-access corroboration remains CAM SSH in one related group. VNC, upload timing and Unraveled stage labels do not establish another method. |
| Global identity and duplicates | CTU and IoT now have paired checks. Neither establishes global identity. NF-ToN-IoT-v3 still lacks original capture mappings. The [UNSW portal](https://research.unsw.edu.au/projects/toniot-datasets) returned HTTP 503 on retry. Keep the whole parent excluded. |
| Independent mixed evaluation | Reserving the only plausible infiltration group leaves training without infiltration. Keeping it for training leaves evaluation without that family. Additional records from one group cannot fix this. |
| Exporter parity | CTU packet agreement is strongly class dependent. IoT checks two representations of one exporter. No equivalent cross-project feature contract was demonstrated. |

The planner now checks whether each required family could be represented on a mixed evaluation network while leaving two training variants disjoint from it. This necessary check cannot approve a split. The original joint search, exclusions, independent mixed validation and calibration, two mixed evaluation networks, ledger reconciliation and balance limits still apply. No maximum over unverified records is claimed.

## CTU-13

Compared all 13 Bro connection logs (4,492,623,515 bytes, 36,305,155 rows) with the earlier Argus candidates. Require an unambiguous directed tuple with identical microsecond start, both packet counts equal and zero reported missed bytes. [Per-capture counts and local Bro SHA-256 hashes](phase1_ctu_parity.json) support reproduction.

| Label | Candidates | Exact | Packet mismatch | Unmatched | Incomplete | Reversed |
|---|---:|---:|---:|---:|---:|---:|
| Botnet | 327,688 | 95,161 | 111,904 | 105,579 | 15,032 | 12 |
| Normal | 350,948 | 335,347 | 1,392 | 702 | 12,561 | 946 |

No canonical tuple and timestamp repeated across exact hits after direction normalization. Nonmatching observations were outside that comparison. Retention was 29.0% for botnet and 95.6% for normal. Selecting only agreements could distort class and scenario coverage. Keep the captures linked.

## AIT

- In eight AIT-LDS testbeds, inspect the intranet server sensor within three seconds of the labeled Apache upload, matching client and TCP on local wall clocks. There were 13 TLS links, multiple links at five sites and zero visible matching HTTP POSTs. This does not identify the one successful flow among the earlier upload candidates.
- Across six CAM scenario 3 archives, exclude six malformed lines. The VNC runs had 17 TCP RFB flows. Three destination and time matches were distinct by exact JSON bytes with no identical copy in another run. With naive times interpreted as UTC, 19 distinct host execution observations matched submitted text within one second during the corresponding session interval. These are host-wide correlations. Neither the client identity nor the execution session is proved by this test. Retain the publisher's lateral movement classification. Do not split related runs.

## Unraveled

All 173 NFStream objects (3,723,532,930 bytes) matched acquisition SHA-256 and S3 object checks. Treat the 26 gateway and 147 subnet files as one enterprise. Require 89 comma-delimited fields without quote interpretation. Exclude 13,169 irregular lines. The remaining 6,863,988 observations included 6,766,747 nominal benign, 34,794 reconnaissance, 27,445 lateral movement, 27,118 foothold and 7,884 other. The unordered endpoint/port pair, protocol and millisecond start repeated in 13,394 groups of two. This key misses sensor clock skew and address translation.

All 27,118 foothold rows were singletons under this key. Of these, 27,111 were labeled encrypted channel and seven path interception. Neither proves external entry. Eight audit and eight authentication files matched publisher Git blob IDs. Among 225,288 audit and 89,192 authentication records of the expected width, none carried the foothold stage. Exclude 66,447 and 17 irregular records, respectively. This is a label screen, not a search of every host log or proof of absence.

## IoT-SFC

The Zeek backup matched the publisher MD5. Read 15,110,984 records from 133 connection logs. Of 42,020,554 v7 rows, 11,769,551 were connections. Using sensor, backup folder and UID, 11,740,796 matched the start, directed tuple and directional packet counts with zero missed bytes. Another 26,687 lacked a key and 2,068 mapped to ambiguous or incomplete raw entries. The raw side had 6,894 repeated or incomplete observations. These counts reconcile without displaced CSV matches. A unique UID does not rule out duplicates under another key.

The separate actor screen found 5,713,892 attack-labeled connections. Of these, 3,082,474 originator rows matched an explicit target, source, declared attack type, start window and zero-based window ID. Only the 14 scanning windows named targets. Another 2,498,959 matched broad windows without specific destinations, and 132,459 used another role or label source. This check uses start time within the declared type. It does not reject collisions with other types, duplicates or invalid durations. It cannot confer botnet or infiltration credit. Do not intersect aggregate totals by subtraction.

## Reproduction

Use Python from the repository root with the local data drive for all inputs. Preserve the [source attributions](../../DATASETS_AND_CITATIONS.md). No command below trains a model.

- Run `verification.phase1.ctu_bro` as a module in the CTU binary directory with the repository on the import path. Use the earlier Argus layout plus number.conn.log for 42 through 54. No arguments aggregates exact matches across captures. Provide numbers for individual comparisons. Local keyed event fingerprints used in the resumable comparison were kept off Git.
- Run `verification.phase1.ait_sensor` with the earlier AIT cache plus ZIP ranges covering the intranet server Suricata eve.json member in each archive. Run `verification.phase1.cam_vnc` with the six scenario 3 archives.
- Run `verification.phase1.iot_pairs` with zeek_backups.zip then iot_dataset_v7.zip. Run `verification.phase1.iot_actor` on the directory holding the CSV archive and all_attacks_logs.json. The paired run preceded the displaced-match counter fix. Its outcomes already sum to all connections, so no matched rows were displaced. Synthetic tests also cover actual displacements.
- Run `verification.phase1.unraveled` on the acquisition directory. The two local JSON manifests dapt_manifest and subnet_manifest hold arrays of local name, object key, byte count, ETag and SHA-256. Name each CSV dapt-NNN.csv using its zero-based index in the original object listing. Use 16 MiB multipart checks and the pinned hash of sorted content hashes. With `--hosts`, use the publisher GitLab tree responses audit.json and auth.json and matching zero-based family-index.dat blobs. The manifests stay local because filenames can encode sensor identities.
- Run `python -B -m unittest tests.test_phase1_evidence tests.test_cam_vnc tests.test_ctu_bro tests.test_phase1_split tests.test_phase1_sources tests.test_benchmark_admission tests.test_benchmark_scorecard`. These tests use synthetic evidence and public aggregate reports.

## Next admission evidence

Seek an independent mixed network with successful initial entry tied to the precise connection and host result, with two distinct methods available on the training side and separate evaluation coverage. Require capture manifests, global duplicate and role checks, and reviewed feature semantics before optimization. Preserve the benchmark and wait for human review before fitting.
