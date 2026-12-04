# G37 offline provisioning and development closeout

## Demonstrated on SentinelAI-Ubuntu-Final

The development guest was checked offline with all eight VirtualBox adapters
disabled. The completed run used v3 for package installation and a separate
application resume after a mount-directory permissions issue. Keep machine
and disk identities in the protected host inventory.

| Check | Recorded result |
| --- | --- |
| Offline APT | v2 stopped at the removal guard. Its newer Python standard library lacked the matching `libpython3.12t64` package. v3 supplied it. Guest simulation selected five upgrades and 15 new packages with zero removals or downgrades. Its dpkg state was unchanged by simulation. The installed entry count rose from 695 to 710. |
| PostgreSQL | Server package `16.15-0ubuntu0.24.04.1`. The application database query passed. |
| Zeek | Core package `1:8.0.11-0`. An offline Zeek initialization check passed. |
| Python | CPython 3.12.3, Ubuntu package `3.12.3-1ubuntu0.17`. The offline application resume completed using the guest virtual environment. |
| Migrations and API | Alembic reached `0004_zeek_browsing`. Backend health reported `ok` after the application resume. |
| Synthetic ingestion | The worker committed a synthetic flow. The flow and checkpoint survived a PostgreSQL restart. |
| Duplicate replay | After worker restart and replay, the worker retained one flow, counted one duplicate, advanced the checkpoint to byte 160 and drained the backlog to zero. |

The protected development archive contains the guest results, runtime
receipts, dependency plan, and v3 and v4 media manifests. The application
resume was separate from the package ISO. These records describe a
development smoke. Live packet capture, native Zeek-to-worker handoff,
detection quality, and live sensor capacity remain unverified.
[Pilot acceptance criteria](adr/0002-g37-sensor-local-postgresql.md)

## Fresh installation and recovery verification

On 2026-11-25, a disposable guest booted from a fresh offline Ubuntu Server
24.04.5 LTS installation. After correction of the disposable account setup,
the verified v4 DVD completed its offline install. The package plan,
migration, worker privileges, Zeek initialization, PostgreSQL restart
persistence, duplicate replay, and backend smoke all passed. An independent
post-install check found PostgreSQL 16.15 bound to loopback, Zeek 8.0.11,
no incomplete dpkg packages, and no broken Python requirements.

A separate standalone copy of the development backup booted offline. The
restored development database was readable at migration
`0004_zeek_browsing` and contained zero Zeek flows. Five synthetic
observer and worker checks passed against the restored environment. Keep
the console receipts with the protected host evidence.

## Offline media retained

| Media | SHA-256 | Verification |
| --- | --- | --- |
| `sentinelai-offline-install-v3.iso` | `3f6e0266eed065627e9bff18a3545e6fdc72bbb887a909b1922076a3d87f1162` | Guest APT and resumed runtime demonstrated. Both VM optical configurations refer to this DVD. |
| `sentinelai-offline-install-v4.iso` | `8b076c15f28c87b11a481263ea26a689d8bb41eecd07de48fa6225e1fba3a9b1` | Sealed media independently verified. The fresh offline install and synthetic runtime checks passed on a disposable guest. |

Keep the authenticated Ubuntu Server 24.04.5 LTS installer and its signature
records alongside the application media. The pinned T4 sensor candidate and
its provenance are separate research evidence.

## Replacement pair pilot verification

On November 26, the offline serial rehearsal demonstrated 33 renewed host
permits and confirmed that the guest closed the capture gate when renewals
stopped. In the first two-guest attempt, the host verified the isolated
topology and both guests renewed their permits. The sensor stopped before
packet capture because Ubuntu's journal command rejected the kernel selector.
The corrected selector returned a cursor and successfully read the kernel
journal after that cursor in an offline check on the same sensor.

The second attempt stopped at the host serial pipe reconnect timeout before
either guest launcher ran. After both guests restarted, the third attempt
renewed both permits. Zeek's packet source toggled the guest's promiscuous
flag, and the sensor monitor stopped the run before admitting the fixture.
All three attempts ended with both replacement links verified down.

With the links still disconnected, the corrected monitor allowed Zeek and
tcpdump to start and stop and rejected an unexpected MTU change. The monitor
accepts only the standalone kernel notification for the promiscuous flag on
the approved sensor interface. The live host check requires VirtualBox to
deny promiscuous forwarding for both replacement adapters.

Attempt 04 renewed both host permits and matched three baseline flow tuples.
The independent recorder captured 35 packets with zero kernel drops. The
first-packet timestamp differences of 1, 10, and 1 microseconds stopped the
pilot at the strict sub-microsecond check. The saved and fresh offline Zeek
replays agreed exactly with the raw PCAP. Two isolated loopback comparisons
using the same collectors reproduced the mismatch on all 40 flows without
early Linux receive timestamping. With it enabled, all 40 flows matched
exactly. Attempt 05 used early receive timestamping for both capture windows
and retains the original timestamp, flow, and packet checks.

Attempt 05 passed baseline reconciliation with three flows and 38 packets.
The normal-load window finished with three committed rows and a drained
checkpoint. The run stopped in the first recovery phase when the active
`conn.log` disappeared. A rotated generation was present in the combined
capture directory. Recovery, duplicate replay, and the dashboard batch remain
pending. Both lab links were disconnected after the failure.

Zeek 8.0.11 aligns its 370-second interval to a clock boundary. Capture startup
and recovery admission can occur at any point within that interval. If the
active path disappears or its generation changes before the three recovery
rows have been observed, the pilot fails at that phase. A disconnected Zeek
8.0.11 loopback probe confirmed that an explicitly selected UTC minute and
one-hour interval rotated at the scheduled second, preserved the old inode,
and wrote the next flow to a new inode without a process restart. The updated
pilot uses that schedule for the combined capture and turns rotation off for
the baseline. It records the scheduled time and retains the original recovery
checks and deadlines.
See [Zeek's rotation calculation](https://github.com/zeek/zeek/blob/v8.0.11/src/util.cc#L739-L765).

Attempt 06 passed on December 2, 2026. Preflight found that the first image
reused Attempt 05's run identifiers. Both guests were shut down with their
links disconnected before rebuilding the image with fresh source, session,
and capture IDs. The verified replacement kept the same workload, code,
and thresholds. The client completed all four fixtures. The sensor reconciled
three baseline flows and 34 packets, then nine combined flows and 112 packets.
After worker recovery, all nine flows were committed with zero rejected rows
and zero backlog. The duplicate control processed two lines and counted one
duplicate. The host monitor recorded a successful closeout with both links
down.

The Attempt 06 dashboard handoff passed on December 2, 2026. With the
sensor link disconnected, a local serial connection transferred the two
sealed Zeek log generations. The receiver checked both digests against the
hashes recorded by the sensor. A disposable PostgreSQL schema committed all
nine records as recorded replay. Replaying the batch retained the same nine
flow IDs, counted nine duplicates, and left zero rejected rows or backlog.
The local API and Chromium dashboard showed all nine flows, the recorded
source and observation point, and `unknown` ground truth. The browser harness
used the existing fixture model at startup. This check covered traffic
review and replay, and did not evaluate model predictions. Raw packets and
original logs stayed on the sensor. The verified batch and receipts are in
protected host storage.

Attempt logs and console receipts are in protected host storage. The updated
host and guest checks enforce the
[capture and recovery gates](adr/0002-g37-sensor-local-postgresql.md#hard-acceptance-gates).

## VM setup retrospective

1. **Keep the isolation and dependency checks.** VirtualBox supplied NAT
   when an adapter section was omitted. Verify adapter settings on the VM
   itself. The APT removal guard protected the guest from a real partial
   Python upgrade. Simulate against the actual target, then verify the
   package transaction, migration, and runtime.
2. **Use ordinary VM operations for daily development.** Rehearsal launchers
   stopped at PowerShell policy, CRLF parsing, VBox process-count assumptions,
   and timestamp precision changes. Use VirtualBox Manager, one development
   VM and a recovery copy. Add automation when it addresses a repeatable
   failure with a testable impact.
3. **Keep evidence with the exact artifact.** Distinguish a package simulation,
   a completed guest run, and a sealed replacement image. Preserve the
   decisive receipts and hashes. The [Ubuntu guide](UBUNTU_DEVELOPMENT.md)
   owns daily setup, and the [roadmap](ROADMAP.md) owns milestone status.
4. **Exercise the actual collectors before reconnecting the lab.** With
   the replacement links disconnected, verify the kernel journal query,
   both collector lifecycles, and rejection of an unexpected interface
   change. Start each live run from a fresh boot of both guests so the host
   connects to fresh VirtualBox serial pipe instances.

## Historical T5 sensor rehearsals

The attempts below exercised the candidate from the G26 sensor baseline.
The development smoke above ran on a different Ubuntu package baseline.

| Attempt | Recorded result |
| --- | --- |
| 01 | Installed the exact candidate APT transaction and ten-wheel Python environment. PostgreSQL started on loopback. A Psycopg SQL placeholder error stopped privilege verification before Zeek initialization and ingestion. VirtualBox rewrote the original sensor's settings backup. |
| 02 | Preflight found a default NAT adapter on a powered-off clone. No guest boot or ISO attachment followed. |
| 03 | PowerShell execution policy stopped the launcher before VM commands ran. |
| 04 | The disk was independent and all adapters were disabled. The CRLF disk readback tripped the parser. Later continuation receipts recorded parser and timestamp checks. They did not establish a completed guest rehearsal. |
| Lifecycle fixtures | A process-count guard stopped the second startup experiment after VirtualBox exposed three frontend processes. Fixture startup and shutdown were observed. |

Keep original rehearsal reports, receipts, scripts, and local inventory
references in protected host storage. The sensor pilot remains pending.
[Approved pilot criteria](adr/0002-g37-sensor-local-postgresql.md)

## Historical T4 sensor provisioning

## Verified inventory

| Item | Observation on 22 November 2026 |
| --- | --- |
| VirtualBox and sensor | VirtualBox 7.2.8 r173730. Sensor powered off, 1 vCPU, 2 GiB assigned RAM, BIOS, and the `g26-clean-isolated` snapshot present. Adapter 1 is Internal Network only. Adapters 2–8 are disabled. |
| Guest and storage | Ubuntu 24.04.5 LTS (`noble`), amd64, installed kernel 6.8.0-147-generic. The active two-file VDI chain exposes a 10 GiB virtual disk and a 9 GiB ext4 root. Clean offline metadata reports 6.34 GiB unreserved free. |
| Python | CPython 3.12.3, Ubuntu build `3.12.3-1ubuntu0.17`, SOABI `cpython-312-x86_64-linux-gnu`, glibc `2.39-0ubuntu8.9`. The package inventory has no `python3.12-venv` or pip package. |
| Zeek and PostgreSQL | Zeek and its installed components are `1:8.0.11-0`. tcpdump is `4.99.4-3ubuntu4.24.04.1`. The 693 installed dpkg entries contain no PostgreSQL package or `libpq5`. |
| Read-only optical feasibility | The IDE controller already presents the G26 bootstrap VISO as an optical device, and the installed guest kernel exposes `sr_mod` and `isofs`. G26 exercised the optical path. Preserve the seed and use an approved optical slot on the rehearsal clone. Actual ISO detection, read-only mounting, guest routes, runtime memory, and filesystem capacity under load require booted evidence. |

VirtualBox supplied the configuration and the active VDI chain was read as binary data without a filesystem mount. Inventory was limited to OS, disk, driver, and package metadata. [VirtualBox virtual storage](https://docs.oracle.com/en/virtualization/virtualbox/7.2/user/storage.html) · [G26 optical and package evidence](research/lab/LEVEL_2_G26_ZEEK_VERIFICATION.md)

## Candidate inputs used for verification

- Freeze SentinelAI at `38f9f7ed8c0a0dc226380ce2cdd5018142d81bbc` and Alembic at `0004_zeek_browsing`. Retain Zeek, locales, SQLite, the base Python runtime, and tcpdump at their sensor-baseline versions.
- Use the 11 installation packages and eight coordinated glibc and Perl security upgrades at the versions, sizes, and SHA-256 digests in the sensor manifest. This includes PostgreSQL `16.15-0ubuntu0.24.04.1`, server and client common packages `257build1.1`, and `python3.12-venv` `3.12.3-1ubuntu0.17` with its Ubuntu bootstrap wheels. [Historical sensor transaction manifest](../examples/g37_t4_sensor_transaction.json)
- For the worker and migration runtime, use the existing roots SQLAlchemy `2.0.45`, Alembic `1.17.2`, psycopg with its binary extra `3.3.2`, and python-dotenv `1.2.4`, with pip `26.3` as the venv installer. The ten-wheel Linux CPython 3.12 closure resolved using only the staged wheels and an empty cache. All staged wheels matched exact filenames, sizes, and SHA-256 values in PyPI release metadata. Run the worker and migration imports on the target ABI during verification. [Hash-checked installation](https://pip.pypa.io/en/stable/topics/secure-installs/)
- The Ubuntu archive signature authenticates the original Noble, Updates, and Security indexes. These indexes establish the package hashes independently of the candidate's local APT signature. Changes to the verified transaction or wheelhouse require renewed review. [APT archive authentication](https://manpages.ubuntu.com/manpages/noble/man8/apt-secure.8.html)

The transaction and candidate manifests preserve their recorded stages.
They document package inputs. The candidate ISO verification below documents
the later build. Guest installation and pilot execution require separate
operator authorization.

## Disposable installation evidence

The initial eight-package staging set was an input to dependency discovery. The disposable installation used the larger closure below.

The disposable resolver authenticated the Noble base, Updates, and Security indexes at snapshot `20261122T130000Z` against the Ubuntu archive key. The fresh test container allowed only loopback and used local APT files and an empty pip cache. APT installed 45 new packages and upgraded two, with zero removals and recommendations disabled. The 47 authenticated files total 79.84 MiB compressed, with 319.08 MiB of declared installed size including the two replacement files. All ten hash-pinned wheels installed from the staged wheelhouse and passed `pip check`. [Reproducible workflow and evidence](https://github.com/HandlessCoding/SentinelAI/actions/runs/45048690311)

At 1 vCPU and 2 GiB RAM with swap disabled, PostgreSQL 16.15 listened only on `127.0.0.1:5432`. The migration role reached `0004_zeek_browsing`. The worker role lacked schema creation permission and committed one synthetic flow with the independently derived key and timestamp. Restarting PostgreSQL preserved the row and checkpoint. Restarting the worker and appending the same line advanced the checkpoint to 160 bytes and counted one duplicate while retaining one flow. The smoke took 6.56 seconds wall time and 1.97 CPU-seconds, with about 609 MiB peak cgroup memory including file cache. The PostgreSQL data directory and Python environment used 46.05 MiB and 57.35 MiB of apparent space. Live Zeek and pilot capacity require separate evidence.

## Sensor-baseline APT simulation evidence

The powered-off disk's dpkg status matched the previously recorded inventory byte for byte. All 693 entries were installed, with versions, architectures, and package relationships intact. The read-only extraction recovered APT configuration, sources and preference fragments, and automatic-install state. The dpkg update journal was empty, and no foreign architecture file was present. The disposable Noble amd64 simulation used the same APT and dpkg versions and pointed APT at the recorded status, automatic-install state, and preferences. It replaced the normal Ubuntu and OBS sources with a signed file-only repository and excluded host service hooks. The guest had no network adapter.

The historical simulation helper checks recorded package-state digests and
APT and dpkg versions. It compares each offer with its supplied pin files.
To reproduce the historical result, independently verify the repository,
key, preferences, roots, and pins against the protected run inputs. Pass
markers alone cannot establish that provenance.

The full 47-file offer and reduced 11-file offer both resolve to 11 new installations, zero upgrades, and zero removals. Existing packages meet the dependency constraints. The candidate closure adds eight coordinated glibc and Perl security upgrades, with zero removals and zero Zeek changes. The simulation acquired all selected files locally using a temporary key scoped to its simulation repository.

| Package | Recorded sensor | Originally staged | Resolver reason, recommended action, and risk |
| --- | --- | --- | --- |
| `libc6` | `2.39-0ubuntu8.9` | `2.39-0ubuntu8.12` | PostgreSQL and LLVM require at least glibc 2.38, so provisioning alone keeps the installed version. Apply `.12` for the security fixes. The C runtime is used by Zeek and Ubuntu services. Rehearse startup against the updated runtime. |
| `libc-bin` | `2.39-0ubuntu8.9` | `2.39-0ubuntu8.12` | The installed tools accept glibc 2.39 and satisfy the provisioning transaction. Update with `libc6` to keep the C runtime and libc tools at the same patch level. Its triggers refresh the loader cache. |
| `locales` | `2.39-0ubuntu8.9` | `2.39-0ubuntu8.12` | The container needed a locale provider. The sensor already has one and accepts the upgraded `libc-bin`. Retain the installed version to avoid locale regeneration or collation changes during provisioning. |
| `perl` | `5.38.2-3.2ubuntu0.6` | `5.38.2-3.2ubuntu0.7` | `libjson-perl` accepts the installed Perl. Apply `.7` for CVE-2026-82560. The upgraded package requires matching `perl-base` and `libperl5.38t64`. Check PostgreSQL package scripts and existing Ubuntu Perl utilities. |
| `libperl5.38t64` | `5.38.2-3.2ubuntu0.6` | `5.38.2-3.2ubuntu0.7` | Retained by the provisioning-only solve and required at exactly `.7` by upgraded `perl`. Keep the interpreter and shared library in sync for installed Perl consumers. |
| `perl-modules-5.38` | `5.38.2-3.2ubuntu0.6` | `5.38.2-3.2ubuntu0.7` | Retained by the provisioning-only solve. The patched interpreter and shared library require at least `.7`. An older module set would fail the dependency constraints. |
| `libsqlite3-0` | `3.45.1-1ubuntu2.8` | `3.45.1-1ubuntu2.9` | The installed library satisfies Python's dependency. The `.9` package changelog documents a nested-join correctness fix. Retain `.8` for T4 and avoid changing the library used by existing Ubuntu/Python clients. |

The glibc patch also requires matching `libc6-dev` and `libc-dev-bin` because the installed development package uses exact-version dependencies. The recommended Perl transaction includes `perl-base` at `.7` to satisfy its exact dependency. The smaller APT transaction retains the existing Zeek packages and includes no OBS artifacts. The recorded-status simulation verifies package constraints. The separate installation and worker smoke exercise runtime behavior on disposable Ubuntu. The simulation addressed package selection. Guest runtime was assessed separately.

The verified 19-file candidate transaction totals 59.20 MiB of archives and about 169.62 MiB estimated net package growth. A separate disposable repeat smoke used these revisions with the disposable environment's supporting packages and the unchanged ten-wheel lock. It passed migrations, loopback binding, flow and checkpoint persistence, and duplicate suppression at 1 vCPU and 2 GiB RAM. It used 638.54 MiB peak cgroup memory including cache, 2.01 CPU-seconds and 6.56 seconds wall time. [Final disposable verification](https://github.com/HandlessCoding/SentinelAI/actions/runs/45051441705)

## Candidate ISO construction and verification

The candidate `SentinelAI-G37-T4-candidate-38f9f7ed.iso` is 80,015,360 bytes with SHA-256 `f236f8efbc63d3c6266baae83eaf59b66f3b4d99b722208e56aaa9fc3e98d5de`. Two assemblies matched byte for byte. An independent ISO reader verified all members. APT 2.8.3 accepted the files extracted from the image, selected the exact 19-package transaction against the recorded baseline, and rejected an incorrect signing fingerprint in a RAM-only simulation.

- Check each APT archive against the input manifest and the Ubuntu signature-to-index-to-package chain. Check all ten wheel hashes and sizes against the input manifest. Export the minimum worker and migration source from the pinned Git commit.
- Sign the file-only APT index with the dedicated candidate key. Scope `Signed-By` to that public keyring and exact fingerprint. Preserve the original Ubuntu evidence, reviewed input manifest, signing fingerprint, and final ISO digest in protected host storage. Establish the candidate identity from the host records before using the public key carried on the media.
- Record the pinned ISO builder, volume label, file order, and timestamps. Read the finished ISO as a file, check the complete filesystem against an allowlist, and recompute every digest. Verify the extracted APT metadata and compare a second build from the same frozen inputs byte for byte. Keep the construction and verification evidence with the artifact on the host.

The 100,000-row synthetic benchmark exceeded its 90-second drain window. It provides no verified completion time or capacity result at that size. [Synthetic benchmark evidence](RELIABILITY_TESTING.md#g37-verification-to-implement)
