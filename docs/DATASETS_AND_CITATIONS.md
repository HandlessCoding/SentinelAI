# Dataset releases and citations

Record the exact release, parent capture lineage, publisher citations, and rights before using or sharing a dataset. Acquisition, academic use, commercial use, and redistribution are separate permissions. Keep source data and restricted derivatives in authorized local storage. This catalog draws on the G36/G36.5 citation audit, public release metadata, and the [research archive](research/README.md).

## UNSW-NB15

UNSW Canberra at ADFA published the capture and prepared tables by Nour Moustafa and Jill Slay. UNSW grants academic research use with the five references below. Commercial use requires author agreement. A general redistribution grant is unverified. [Publisher release and terms](https://research.unsw.edu.au/projects/unsw-nb15-dataset)

| Exact release | SentinelAI use |
| --- | --- |
| Official `UNSW_NB15_training-set.csv` | Level 1 development and fitting. G32 through G33 use grouped development partitions from this same file. G32.2's locked internal challenge stays within that training lineage. [Level 1 audit](research/level-1/DATASET_ANALYSIS.md) · [Development experiments](research/level-2/LEVEL_2_EXPERIMENTAL_BASELINE.md#g32-unsw-nb15-development-restart) |
| Official `UNSW_NB15_testing-set.csv` | Sealed official partition used historically for G10's frozen Level 1 evaluation. Keep sealed for later development and treat the published result as historical. [G10 evaluation and pinned identity](FINAL_MODEL_EVALUATION.md#official-test-results) |
| Original four-table `UNSW-NB15_1.csv` through `UNSW-NB15_4.csv` | Screened on paper and considered for lineage and exporter parity in G13/G34. The official prepared files and NF-UNSW derivatives share the same capture lineage, which rules out independent confirmation. [G13 strategy](research/level-2/LEVEL_2_DATA_STRATEGY.md#dataset-comparison) · [G34 exporter assessment](LAB_GUIDE.md#qualify-the-zeek-native-feature-contract) |

UNSW requires these five academic references for its data. It also asks authors discussing the feature algorithms to cite Moustafa's 2017 thesis, chapter 3. [Publisher citation list and thesis](https://research.unsw.edu.au/projects/unsw-nb15-dataset)

1. Moustafa and Slay, MilCIS 2015 dataset paper. [DOI](https://doi.org/10.1109/MilCIS.2015.7348942)
2. Moustafa and Slay, 2016 UNSW-NB15 and KDD99 statistical comparison. [DOI](https://doi.org/10.1080/19393555.2015.1125974)
3. Moustafa, Slay, and Creech, geometric-area analysis in *IEEE Transactions on Big Data*, online 2017. [DOI](https://doi.org/10.1109/TBDATA.2017.2715166)
4. Moustafa, Creech, and Slay, 2017 finite Dirichlet mixture chapter. [DOI](https://doi.org/10.1007/978-3-319-59439-2_5)
5. Sarhan, Layeghy, Moustafa, and Portmann, 2021 NetFlow datasets chapter. [DOI](https://doi.org/10.1007/978-3-030-72802-1_9)

## TON_IoT and UQ NetFlow derivatives

**Original TON_IoT network release.** UNSW Canberra at ADFA publishes the original network subset. The repository records it as the parent of NF-ToN-IoT-v2 and screened its metadata in G17. The exact artifact revision for any future original-file acquisition remains unverified. UNSW permits academic research with the following eight citations. Commercial use requires the author's permission and general redistribution is unverified. Confirm how these requirements apply to derivative-only use. [UNSW release and terms](https://research.unsw.edu.au/projects/toniot-datasets) · [Network catalog record](https://doi.org/10.26190/5d7ac9bfe8487) · [G17 provenance](research/level-2/LEVEL_2_PROVENANCE_AND_DATA.md)

1. Moustafa, 2021 distributed architecture and Network TON_IoT paper. [DOI](https://doi.org/10.1016/j.scs.2021.102994)
2. Booij, Chiscop, Meeuwissen, Moustafa, and den Hartog, ToN IoT heterogeneity and feature standardization, online 2021. [IEEE record](https://ieeexplore.ieee.org/document/9444348)
3. Alsaedi, Moustafa, Tari, Mahmood, and Anwar, 2020 TON_IoT telemetry paper. [IEEE record](https://ieeexplore.ieee.org/document/9189760)
4. Moustafa, Keshk, Debie, and Janicke, 2020 federated Windows dataset paper. [DOI](https://doi.org/10.1109/TrustCom50675.2020.00114)
5. Moustafa, M. Ahmed, and S. Ahmed, 2020 ToN_IoT Linux evaluation. [DOI](https://doi.org/10.1109/TrustCom50675.2020.00100)
6. Moustafa, 2019 TON_IoT datasets presentation, eResearch Australasia. [Proceedings record](https://conference.eresearch.edu.au/wp-content/uploads/2019/08/2019_eResearch_59_New-Generations-of-Internet-of-Things-Datasets-for-Cybersecurity.pdf)
7. Moustafa, 2019 review of IoT, fog, and cloud architecture. [arXiv record](https://arxiv.org/abs/1906.01055)
8. Ashraf, Keshk, Moustafa, Abdel-Basset, Khurshid, Bakhshi, and Mostafa, 2021 IoTBoT-IDS paper. [DOI](https://doi.org/10.1016/j.scs.2021.103041)

**UQ releases.** Credit the original capture publishers and the UQ authors who reconstructed the flows. Use the publisher's version-specific citation. For v1 cite Sarhan, Layeghy, Moustafa, and Portmann's [NetFlow chapter](https://doi.org/10.1007/978-3-030-72802-1_9). For v2 cite Sarhan, Layeghy, and Portmann's [standard feature set paper](https://doi.org/10.1007/s11036-021-01843-0). For v3 cite Luay, Layeghy, Hosseininoorbin, Sarhan, Moustafa, and Portmann's [temporal analysis](https://arxiv.org/abs/2503.04404). UQ's catalog supplies release-specific links and BibTeX. Where UQ's academic terms are recorded, they allow cited academic research and require author agreement for commercial use. Verify the exact artifact terms and upstream requirements before acquisition or sharing. General redistribution of the UQ derivatives is unverified. [UQ release catalog](https://staff.itee.uq.edu.au/marius/NIDS_datasets/) · [UQ v2 terms](https://rdm.uq.edu.au/files/a4ad7080-ef9c-11ed-a964-b70596e96ad5)

| Exact release | Original capture and SentinelAI use |
| --- | --- |
| [NF-ToN-IoT-v2](https://doi.org/10.48610/38a2d07) | UNSW TON_IoT. Cite this deposit and the UQ v2 paper. G14–G17 used this standalone release for quality audit, feature engineering, and exploratory development. [Acquisition and use](research/level-2/LEVEL_2_DATA_AUDIT.md) |
| NF-ToN-IoT v1 (`NF-ToN-IoT`) | UNSW TON_IoT. G13 proposed a smaller fallback before training. |
| [NF-ToN-IoT-v3](https://doi.org/10.48610/44d7c5e) | UNSW TON_IoT. G15/G17 compared release metadata and temporal feature definitions. Same capture lineage; used in later offline development. |
| NF-UNSW-NB15 v1 (`NF-UNSW-NB15`) | UNSW-NB15 lineage reference. Shares the Level 1 capture. |
| `NF-UNSW-NB15-v2` | UNSW-NB15 lineage reference. Shares the Level 1 capture. |
| `NF-UNSW-NB15-v3` | Used in later offline development. Shares the Level 1 capture. |
| NF-BoT-IoT v1 (`NF-BoT-IoT`) | UNSW BoT-IoT. Smaller development fallback. |
| `NF-BoT-IoT-v2` | UNSW BoT-IoT. Screened as a second development source. |
| `NF-BoT-IoT-v3` | UNSW BoT-IoT. Used in the later offline recording study. |
| [NF-CSE-CIC-IDS2018-v2](https://doi.org/10.48610/e9636b7) | CSE and UNB CIC. Cite this deposit and the UQ v2 paper. The planned benchmark is sealed and excluded from acquisition, training, and development screening. General usage metadata supplies no verified derivative redistribution grant. |
| NF-CSE-CIC-IDS2018 v1 (`NF-CSE-CIC-IDS2018`) | Alternate version of the reserved parent. Excluded from development. |
| `NF-CSE-CIC-IDS2018-v3` | Temporal version of the reserved parent. Excluded from development. |
| NF-UQ-NIDS v1 (`NF-UQ-NIDS`) | UQ merge of UNSW-NB15, TON_IoT, BoT-IoT, and CSE-CIC-IDS2018 derivatives. Metadata only. Contains the reserved campaign and is excluded from development. |
| `NF-UQ-NIDS-v2` | UQ merge of the v2 derivatives of those four original captures. Metadata only. Contains the reserved campaign and is excluded from development. |

**Original BoT-IoT.** UNSW Canberra at ADFA publishes the original corpus and a 5% extraction. Used as parent lineage metadata only. UNSW grants academic use with the six citations below. Commercial use requires author agreement. Redistribution and applicability of parent conditions to derivative-only reuse remain unverified. [UNSW release, citations, and terms](https://research.unsw.edu.au/projects/bot-iot-dataset)

1. Koroniotis, Moustafa, Sitnikova, and Turnbull, 2019 BoT-IoT dataset paper. [Author preprint](https://arxiv.org/abs/1811.00701)
2. Koroniotis, Moustafa, Sitnikova, and Slay, MONAMI 2017 IoT network forensics chapter. [DOI](https://doi.org/10.1007/978-3-319-90775-8_3)
3. Koroniotis, Moustafa, and Sitnikova, 2020 Particle Deep Framework article in *Future Generation Computer Systems*. [Publisher record](https://www.sciencedirect.com/science/article/abs/pii/S0167739X19325105)
4. Koroniotis and Moustafa, 2020 particle-swarm and deep-learning network forensics preprint. [arXiv record](https://arxiv.org/abs/2005.00722)
5. Koroniotis, Moustafa, Schiliro, Gauravaram, and Janicke, 2020 smart-airport security and reliability review. [IEEE record](https://ieeexplore.ieee.org/document/9252856)
6. Koroniotis, 2020 UNSW thesis on IoT botnet forensics. [UNSW record](https://unsworks.unsw.edu.au/fapi/datastream/unsworks%3A69386/SOURCE02?view=true)

## CIC releases

| Exact release and attribution | Citation and terms | SentinelAI use |
| --- | --- | --- |
| Original CIC-IDS2017, UNB Canadian Institute for Cybersecurity. `MachineLearningCSV` and `GeneratedLabelledFlows` are alternate original exports. | Cite the dataset and [Sharafaldin, Lashkari, and Ghorbani, ICISSP 2018](https://doi.org/10.5220/0006639801080116). UNB's general FAQ permits redistribution of its releases with both citations. Check provenance before applying this to a specific copy. [UNB release](https://www.unb.ca/cic/datasets/ids-2017.html) · [UNB dataset FAQ](https://www.unb.ca/cic/datasets/#faq) | Original lineage and schema screening in G13/G17. The corrected archive below supplied the audit data. |
| CNS 2022 `CICIDS2017_improved.zip`, corrected by Liu, Engelen, Lynar, Essam, and Joosen from the original UNB captures. | Cite the original CIC paper and the [CNS 2022 correction](https://doi.org/10.1109/CNS56114.2022.9947235). The corrected archive's separate redistribution terms remain unverified. [Correction authors' release](https://intrusion-detection.distrinet-research.be/CNS2022/CICIDS2017.html) | G18 acquisition and audit, G19 chronological development feasibility. The proposed G19 comparison failed its support gates. A later whole-recording development trial used the same release; it is not a fresh lineage. [Later trial](research/level-2/RECORDING_VALIDATION_2026-12-09.md) · [G18 identity](research/level-2/LEVEL_2_CIC_AUDIT.md) · [G19 outcome](research/level-2/LEVEL_2_CHRONOLOGICAL_BASELINE.md) |
| LYCOS-IDS2017, Le Mans University authors Rosay, Carlier, Cheval, and Leroux, re-extracted from UNB captures. Packaged revision remains unverified. | Cite the original lineage and the references in the authors' citation block, the [WI-IAT 2021 correction](https://doi.org/10.1145/3486622.3493973), [ICISSP 2022 analysis](https://doi.org/10.5220/0010774000003120), and [2023 IoT IDS study](https://doi.org/10.1007/s42979-023-01849-3). CSVs are offered to researchers. Packaged-data redistribution is unverified. [Authors' citation and terms](https://lycos-ids.univ-lemans.fr/) | G17 metadata screening as a separate alternative. |
| Original CSE-CIC-IDS2018 AWS distribution, Communications Security Establishment and UNB Canadian Institute for Cybersecurity. | UNB allows redistribution with the dataset citation and AWS registry link. For use of that distribution, include the actual access date in the AWS citation. The registry links the [companion methods paper](https://doi.org/10.5220/0006639801080116). This grant is for the original distribution. [UNB terms](https://www.unb.ca/cic/datasets/ids-2018.html#5-license) · [AWS citation](https://registry.opendata.aws/cse-cic-ids2018/#how-to-cite) | Parent of the sealed UQ benchmark. The original and corrected 2018 variants stay outside development. No source archive revision was acquired. |
| CNS 2022 corrected CSE-CIC-IDS2018, Liu et al. | Credit the original 2018 release and the [CNS 2022 correction](https://doi.org/10.1109/CNS56114.2022.9947235). Derivative redistribution terms and exact archive revision remain unverified for SentinelAI. | Lineage of the reserved campaign only. Excluded from development. |
| CIC IoT-DIAD 2024, UNB Canadian Institute for Cybersecurity. | Cite the dataset and [Rabbani et al., IEEE IoT Journal](https://doi.org/10.1109/JIOT.2024.3522863). UNB's general FAQ permits redistribution of its releases with both citations. Exact archive revision and terms for any separately obtained derivative remain unverified. [UNB release](https://www.unb.ca/cic/datasets/iot-diad-2024.html) · [UNB dataset FAQ](https://www.unb.ca/cic/datasets/#faq) | G20 metadata-only screening. Field parity and stable whole-capture identities remain unverified. [G20 candidates](research/level-2/LEVEL_2_CAPTURE_DATA_STRATEGY.md) |

## IoT-SFC

Abdelwahid Oubaalla and Naif Arab University for Security Sciences released
IoT-SFC v2 in October 2026 under CC BY 4.0. The study uses the Zenodo record
23371775 and its `iot_dataset_v7.zip` export. The local archive matched
the Zenodo MD5 and the SHA-256 from the linked Mendeley version 7 deposit.
Credit the publisher, link the license, and identify any changes when
sharing derivatives. [Zenodo release](https://doi.org/10.5281/zenodo.23371775) ·
[Mendeley version 7](https://doi.org/10.17632/j9xffc2psb.7) ·
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)

The April 2025 testbed is separate from TON_IoT. Use the publisher's Zeek
connection records and preserve backup and sensor boundaries. Reconcile
each evaluated export group with the corresponding raw Zeek connection
logs by UID and field values. The full archive can still omit raw UIDs
from individual groups. Keep unmatched flows and ambiguous publisher
labels unknown. Report complete-group and matched-subset results
distinctly. Publisher attack windows provide testbed labels. They do not
establish production performance.

## Stratosphere Laboratory and other capture candidates

| Exact release and attribution | Citation and terms | SentinelAI use |
| --- | --- | --- |
| IoT-23 v1.0.0, Stratosphere Laboratory at Czech Technical University in Prague, Garcia, Parmisano, and Erquiaga (2020). | Cite the [versioned Zenodo deposit](https://doi.org/10.5281/zenodo.4743746). CC BY 4.0 permits reuse and redistribution with credit, license link, and indication of changes. [Publisher citation](https://www.stratosphereips.org/datasets-iot23) · [Rights metadata](https://api.datacite.org/dois/10.5281/zenodo.4743746) | Publisher metadata and original capture lineage for G21–G24. G23/G24's row audits used the separately identified Kaggle derivative. |
| Kaggle IoT-23 upload v1, `surajsooraj26`, a repackaging consistent with the CTU v1 lineage. | Credit the uploader and the original creators separately. The upload lists CC0. Authority to waive CTU attribution, exact converter and source revision, and rights to redistribute this copy remain unverified. [Kaggle upload](https://www.kaggle.com/datasets/surajsooraj26/iot-23) | G23/G24 audited and reconciled the 23 CSVs. Research stopped before fitting. [Reconciliation](research/level-2/LEVEL_2_IOT23_CAPTURE_RECONCILIATION.md) |
| IoT-23 v2, revised Stratosphere Laboratory/CVUT release. | The publisher README requests citation. Exact v2 citation, DOI, and updated-label reuse or redistribution terms remain unverified. Retain credit to the original creators and verify v2 terms directly before use. [Publisher v2 README](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/README.html) | G20–G22 used publisher metadata to assess feasibility. Acquisition was blocked and v2 supplied no fitted model. [Acquisition record](research/level-2/LEVEL_2_DATA_RECOVERY_AND_FEASIBILITY.md) |
| CTU-SME-11 v1.0.0, CTU Prague, Bendl, Valeros, and Garcia (2023). | Cite [Zenodo 7958259](https://doi.org/10.5281/zenodo.7958259). Deposit CC BY 4.0 permits reuse and redistribution with attribution and notice of changes. | G22 screened the publisher summary and sampled bounded evidence from the Slips derivative. No full device packages were acquired. [G22 scope](research/level-2/LEVEL_2_DATA_RECOVERY_AND_FEASIBILITY.md) |
| StratosphereLinuxIPS `test18-malicious-ctu-sme-11-win`, CTU-SME-11 v1.0.0 excerpt published by the Slips maintainers. | Cite the parent deposit and credit the [Slips excerpt](https://stratospherelinuxips.readthedocs.io/en/develop/datasets.html#test18-malicious-ctu-sme-11-win). The artifact blob IDs are recorded in G22. Separate terms for the excerpt and sidecars remain unverified for redistribution. | G22 bounded schema and label feasibility audit. One excerpt could not establish capture-level independent groups. [G22 evidence](research/level-2/LEVEL_2_DATA_RECOVERY_AND_FEASIBILITY.md) |
| CTU-13 original 13-scenario release, Stratosphere Laboratory/CTU Prague. | Publisher lists CC BY and requests [García, Grill, Stiborek, and Zunino, 2014](https://doi.org/10.1016/j.cose.2014.05.011). Verify license version, exact Argus or text export revision, and terms before acquisition or redistribution. [Publisher release](https://www.stratosphereips.org/datasets-ctu13/) · [License overview](https://www.stratosphereips.org/datasets-overview/) | G20–G22 fallback metadata screening. Feature and grouping limits prevented approval for training. |
| UNSW-IoTraffic, Dryad release dated 2025-08-29, Wannigama, Sivanathan, and Habibi Gharakheili. | Cite the [Dryad deposit](https://doi.org/10.5061/dryad.w0vt4b94b) and its [IEEE descriptor](https://doi.org/10.1109/IEEEDATA.2025.3602010). Dryad publishes data under CC0 and asks for scholarly citation. Check any separately sourced copies and analysis code terms before reuse. [Dryad reuse terms](https://datadryad.org/help/guides/reuse) | Metadata-only candidate for independent negative-traffic review. The records lack reviewed ground truth for SentinelAI. [G20 candidate](research/level-2/LEVEL_2_CAPTURE_DATA_STRATEGY.md) |

**SentinelAI controlled lab evidence.** G25 used synthetic evidence. G26/G27 used locally authorized benign recordings. G35 audited feature coverage and G36 used authorized recorded replay. Cite the project reports and capture provenance when permitted. Raw captures, derived rows, and authorization records stay local. Sharing requires explicit authorization for the particular evidence. [Lab research index](research/README.md#controlled-lab-records) · [G35 qualification and G36 verification](LAB_GUIDE.md#g35-qualification-result)

## CyberFlowIoT-GICAP v1

Martínez González et al., Universidad de Burgos, release v1, CC BY 4.0.
The processed full-flow Parquet and a capture manifest supported the
[recording-separated development trial](research/level-2/RECORDING_VALIDATION_2026-12-09.md).
The trial did not fetch raw captures or establish independent field labels.
[Dataset and license](https://doi.org/10.71486/dyxt-2r24) ·
[Data descriptor](https://doi.org/10.1016/j.dib.2026.112717)

## SWE497 Phase 1 follow-up, 17 December 2026

[Qualification record and split decision](research/level-2/PHASE1_QUALIFICATION.md). These are aggregate development audits. Reuse clearance for a combined training or commercial deployment remains open. No raw logs, labels, archive contents, or trained artifacts belong in this repository.

| Release | Attribution and access | Lineage and scope |
|---|---|---|
| [CTU-13](https://www.stratosphereips.org/datasets-ctu13/) | García, Grill, Stiborek and Zunino, [An empirical comparison of botnet detection methods](https://doi.org/10.1016/j.cose.2014.05.011). [Publisher CC BY statement](https://www.stratosphereips.org/datasets-overview). | Pair the bidirectional flow CSV and labeled Argus records for each CTU capture 42–54. Treat as a single project. Exclude background and reconcile related CTU releases. |
| [AIT Netflow](https://doi.org/10.5281/zenodo.13168643) | AIT Austrian Institute of Technology, released on Zenodo under CC BY 4.0. Retain the deposit attribution and its cited source publications. | Derived from [AIT-LDS 2.0](https://doi.org/10.5281/zenodo.5789064). The eight testbeds and the host evidence are related. Partial host member checks do not certify the whole deposit or redistribution. |
| [CAM-LDS](https://doi.org/10.5281/zenodo.18861762) | AIT Austrian Institute of Technology, CC BY 4.0. Cite the exact Zenodo deposit. | Scenario 3, six runs. Shared observations preclude independent run splits. Group with AIT for source accounting. |
| [NF-ToN-IoT-v3](https://doi.org/10.48610/44d7c5e) | UQ data deposit. Preserve the UNSW attribution and upstream citations above. The UQ delivery page restricts commercial reuse. | One export from the TON_IoT lineage. The payload manifest matched. No independent credit for earlier exports. |
| [Original AWS distribution](https://registry.opendata.aws/cse-cic-ids2018/) | CSE and UNB CIC, accessed 17 December 2026 for identity checks. See the original release terms above. | The previous no-acquisition statement described an earlier milestone. Seven processed CSVs and corresponding raw archives were already present in the separate SWE497 workspace. The campaign remains excluded. Earlier development exposure precludes assuming untouched independence for a related benchmark. |

## SWE497 Option A supplements

The CSE-CIC-IDS2018 reservation remains in force. Use one reviewed parent ID per project across releases and never count derivative tables or alternate time windows as new independent networks. The following development screens confer no redistribution, production or training approval.

| Deposit | Attribution and rights | Scope |
|---|---|---|
| [University of West Florida](https://datasets.uwf.edu/) | UWF publishes under CC BY 4.0. Credit the university and the [UWF-ZeekData24 methods paper](https://www.mdpi.com/2306-5729/10/5/59) as methodological context. | The [19 files](../verification/phase1/uwf_manifest.json) are from [Fall24-2](https://datasets.uwf.edu/data/UWF-ZeekDataFall24-2/csv/), [Sum25-1](https://datasets.uwf.edu/data/UWF-ZeekDataSum25-1/csv/) and [Sum25-2](https://datasets.uwf.edu/data/UWF-ZeekDataSum25-2/csv/). One UWF parent. No prior comparison recordings are added. Digests were computed locally. |
| [CESNET-CC25 IP flows](https://doi.org/10.5281/zenodo.16753890) | Oškera et al., *Botnet Detection Through Periodic Patterns in Command-and-Control Network Traffic*, CNSM 2025. Cite the deposit and paper. CC BY 4.0. | The labeled archive includes chronological test files. Only train.csv members were parsed. The 1 MiB compressed benign archive probe was used for layout only. Laboratory and backbone sources differ by class. Check CTU relations before considering independence. |
| [IoT-SFC](https://doi.org/10.5281/zenodo.23371775) | Abdelwahid Oubaalla, Naif Arab University for Security Sciences. CC BY 4.0. Retain author, release and modification attribution. | Use the previously acquired v7 flow table and session JSON as one testbed. Never add overlapping versions or double-count botnet-simulated DDoS as two families. |
| [Unraveled](https://gitlab.com/asu22/unraveled/-/tree/master/data) | Myneni et al., [Unraveled � A semi-synthetic dataset for Advanced Persistent Threats](https://www.sciencedirect.com/science/article/pii/S1389128623001330), Computer Networks 227 (2023), 109688. The data README links to the [repository license](https://gitlab.com/asu22/unraveled/-/blob/master/LICENSE). Confirm scope before reuse. | [DAPT2021](https://dapt2021.s3.amazonaws.com/README.txt) NFStream gateway and subnet observations, plus selected host logs. One enterprise. Passive qualification only. |

The [paired evidence audit](research/level-2/PHASE1_EVIDENCE.md) also uses the CTU-13 Bro logs, IoT-SFC Zeek backup, CAM-LDS scenario 3 and AIT-LDS intranet sensor records from the deposits listed above. Keep publisher archives and row-level outputs outside Git.
