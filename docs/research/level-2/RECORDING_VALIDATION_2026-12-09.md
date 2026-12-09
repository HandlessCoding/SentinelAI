# Recording-separated detector validation

**Status: offline development only.** Keep the packaged Level 1 model and its
threshold unchanged. None of the new candidates met the full validation gate.
The reported results do not measure live detection or authorize deployment.

## What was tested

| Evidence | Result and limit |
| --- | --- |
| [Frozen Level 1 evaluation](../../FINAL_MODEL_EVALUATION.md) | The UNSW-NB15 forest at 0.5 measured 99.35% recall and 32.81% false-positive rate (FPR) on its historical public test. This is a different model and feature contract from the experiments below. |
| Grouped UNSW training-subset development | Best accuracy was 90.25% at 0.87% pooled FPR and 86.07% recall; the worst supported slice reached 1.81% FPR. A stricter candidate kept supported slices below 1%, but had 83.45% recall. |
| UQ NetFlow v3 development and transfer | Two candidates passed on one within-UNSW NetFlow day. The same frozen candidates failed on all 11 adequately supported BoT-IoT and ToN-IoT test days. One recorded 99.20% accuracy with 97.09% FPR on an attack-heavy sample. The NetFlow UNSW variant shares the original UNSW capture lineage. |
| CyberFlowIoT-GICAP v1 | 164 recordings formed 62 groups after combining overlapping or nearby recording intervals. The six offline fits did not generalize across the three group-separated rotations. In the worst rotation one group produced 253,292 of 253,317 false positives for the richer model. This is a single lab with publisher reference labels. |
| Corrected CIC-IDS2017 | Four mixed daily recordings were rotated as whole units; two were used for fitting, one for calibration, and one for evaluation. Monday, the standalone benign recording, was used only for evaluation. Friday's richer candidate reached 99.39% accuracy, 0.85% FPR and 99.66% recall on the mixed recording, but 1.16% FPR on Monday. None of the eight fits passed the full gate. |

The CIC trial is a later experiment on the G18/G19 dataset lineage, not a
pristine release holdout. Attempted and unknown labels were excluded in this
binary analysis, not reclassified as benign. Labels and reviewer judgments
should stay separate. The Burgos, UQ, and CIC contracts are not interchangeable:
they use different exporters or settings. The research did not reopen the
reserved AWS/CSE-CIC-IDS2018 lineage or the official UNSW test. The latter was
already used historically for G10.

Sources and redistribution limits are in the [dataset catalog](../../DATASETS_AND_CITATIONS.md).
This page contains aggregate findings only. Keep captures, data, checkpoints,
private evidence and local experiment output outside Git. If storing them under
the checkout, use the ignored `local-research/` directory.

## Next gate

1. Qualify a second independent benign-only recording with documented
   provenance, label scope and matching CICFlowMeter settings. Verify flow
   boundaries, direction, duration units and byte accounting, not just column
   names. Re-exports of the same capture do not count as a second recording.
   [TRUSTLab](https://doi.org/10.3389/fcomp.2026.1803271) is a lead, not a
   qualified replication: its benign data come from a different lab, the
   released tables are organized by class, and exporter parity with the
   corrected CIC-IDS2017 release has not been demonstrated.
2. Replay the saved Friday candidate with its original cutoff if the source
   qualifies. Report the false-positive count, benign denominator, and false
   alerts per hour where exposure is known. This is a diagnostic, not a final
   pass. Do not tune on the existing Monday results.
3. Before any final test, freeze a capture-separated evaluation with both
   standalone benign and mixed background traffic. The research goal is at
   least 99% accuracy, under 1% FPR and at least 95% attack recall on supported
   conditions. Report coverage and recording-level uncertainty. Two hundred
   rows per class is a descriptive floor, not proof that FPR is below 1%.
4. Keep the Zeek-native pilot and file triage separate. Do not promote a model
   without representative capture evidence, feature parity and separate
   release approval.
