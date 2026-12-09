# IoT-SFC independent DoS evaluation

The goal is at most 5% false positives and at least 95% DoS recall while
preserving recall in supported attack families. IoT-SFC supplies a different
testbed from TON_IoT. The frozen forests and decision cutoffs were carried
forward from TON_IoT without refitting on IoT-SFC. See the exact release,
license, and matching requirements in the [dataset catalog](../../DATASETS_AND_CITATIONS.md#iot-sfc).

| Evaluation | False-positive rate | DoS recall | Decision |
| --- | --- | --- | --- |
| Five raw-matched IoT-SFC groups, frozen baseline | 8.13% | 96.37% | False-positive target missed |
| Same five groups, DoS-informed forest | 8.35% | 96.37% | TON_IoT improvement did not transfer |
| Four later groups, publisher-matched subsets, baseline plus UDP add-on | 15.34% | 99.996% | UDP improved with zero added benign alerts on these subsets |
| Three new groups, one complete and two publisher-matched subsets, with narrow TCP deferral | 5.37% | 100% | False-positive target missed |
| New attack-bearing group, publisher-matched subset, with unknown-transport deferral | 4.05% | 100% | Metric targets met on matched rows. Whole-group evidence incomplete. |
| New benign group, complete UID coverage, with unknown-transport deferral | 1.00% | No labeled DoS flows | False-positive target met for this group |

In the four-group subset, actual UDP flood detections rose from 132 to
2,465 out of 2,467. Almost all positives were in one capture group.
The UDP add-on retained every baseline alert. It uses fields available
in the exported Zeek connection record. Live alert latency remains
unverified.

The narrow TCP trial deferred 565 of 3,323 false alerts and preserved all
137,856 labeled DoS detections in its three-group comparison. The
complete group alone finished at 5.21% false positives. The fresh
groups supplied no UDP flood labels. Deferred alerts represent
insufficient evidence and remain visible for review.

The unknown-transport trial froze one additional insufficient-evidence
pattern before scoring. In the attack-bearing group it reduced false alerts
from 1,549 to 859 out of 21,204 benign flows. All 144,560 labeled DoS
flows still alerted, including 2,630 UDP flood flows with UDP transport
and 878 MQTT DoS flows. No supported attack family lost recall. Only
1,429,526 of the 1,919,507 raw UIDs had a publisher match. The scorer
retained 498,882 raw records as unknown or outside scoring eligibility.

In the fully matched benign group, false alerts fell from 1,016 to 340
out of 34,113 labeled benign flows. This group provided no attack recall
evidence. Both groups were reserved before scoring. A fully matched
attack-bearing test with class coverage remains required for promotion.

Exact UID and feature matching can validate the rows shared between the
published export and raw Zeek logs. Missing labels still limit
representativeness. The reported numbers are offline development results
on qualified rows. The production detector and sealed benchmark were
left in place. Shadow evaluation remains gated on the agreed detection
targets and evidence coverage.
