# Offline File Triage prototype

This standalone dashboard does not mount routes in SentinelAI's normal API or
appear in its production frontend. It does not need a model or database.

1. On an isolated development machine, start the local-only dashboard from the
   repository root with the existing Python environment:
   `python -m tools.file_triage.dashboard`.
2. Open `http://127.0.0.1:5188`, select one of the supplied `fixtures/*.pe.bin` files,
   then click **Run file checks**. Do not run the fixture itself.
3. For real tool results, set `SENTINEL_TRIAGE_CAPA` and
   `SENTINEL_TRIAGE_GHIDRA` to absolute paths to the trusted local executable
   and the Linux Ghidra `analyzeHeadless` launcher, respectively, before
   starting the dashboard. If a tool is not configured its check is unavailable.

The fixture calls the Windows clock API and returns. It was built from the
included `clock.c` using MinGW GCC 15.1.0 with
`gcc -Os -s -Wl,--no-insert-timestamp -o clock.exe clock.c`.
It is stored with a non-executable extension to discourage accidental launch.
The dashboard accepts only the three exact SHA-256 digests in the fixture catalog. See
[fixture expectations](FIXTURE_EXPECTATIONS.md) for the anticipated findings. Do not submit
private files or malware. Static checks run against a temporary copy; the
app does not retain an investigation, send files off-machine, or execute them.
A rule finding is an inference from bytes, and Ghidra's symbol observation
does not establish execution or intent. capa runs the two pinned file-scope rules with its normal
JSON backend. Ghidra reads the PE loader's external symbols without running
auto-analysis.
Both subprocess deadlines stay unchanged (30 seconds and 90 seconds).

The report separates observed rule/symbol evidence, inferences with evidence IDs,
and unverified claims. Match, no match, unavailable, and failed are distinct.
No match means neither tracked import was found by that tool, not that the
file is safe. No external agent is connected. Live traffic, database changes, and
hosted deployment are out of scope.

## Verification

Run `python -B -m unittest discover -s tests -p test_local_file_triage.py -v`.
To exercise the local browser with the tools unset, start the dashboard and run
`node tools/file_triage/browser-smoke.mjs` with `SENTINEL_TRIAGE_BROWSER` pointing
to a local Chromium executable. Unit and simulated results do not qualify the
native tool adapters; verify the real capa rule finding and Ghidra external
symbol on the isolated lab before treating the prototype as complete.

For the native Firefox check, use the existing offline Python environment with
the two scanner paths configured as above. From the repository root, run
`python -B tools/file_triage/browser_smoke_firefox.py /path/to/geckodriver` using
the trusted, preinstalled driver. The smoke test starts its own loopback
dashboard and WebDriver, exercises the three explicit clicks and rejection,
then closes both listeners. No driver download or guest networking is needed.

When checking manually, use the isolated guest browser and verify all three
[fixture expectations](FIXTURE_EXPECTATIONS.md). Never execute the fixtures.
For the Chromium smoke script, set `SENTINEL_TRIAGE_SMOKE_TOOLS=1` only if both
native tools are configured; its default checks the missing-tools path. Set
`SENTINEL_TRIAGE_SMOKE_REPORTER=1` when starting the server with
`--local-reporter` to check the reporter's browser output. Do not connect the
lab to a network to obtain dependencies; stage pinned packages on trusted
read-only media and eject it before the run.

## Optional local reporter

By default, the standalone dashboard shows its full static report with the
local reporter off. To additionally highlight findings supported by both capa
and Ghidra, start the standalone dashboard with:

```text
python -B -m tools.file_triage.dashboard --local-reporter
```

The reporter runs only after an analyst clicks **Run file checks** on an
approved fixture. It is deterministic and runs in the same Python process.
It receives only immutable evidence IDs, not bytes, filenames, paths, raw
tool output, or observation prose. It does not use a model, network, new
subprocess, or external agent. Every selected evidence group must exactly
match an existing inference, and displayed text comes from the static report.
Single-tool evidence remains visible in that report without being highlighted.
If nothing qualifies or the reporter fails or returns an invalid selection,
the full static report remains visible.

An external analyst-connected agent and evidence export are not part of
this feature. Do not upload private files or submit new fixtures.

## Native static tool verification

### December 7 isolated run

Seven focused Python tests and the three-case Chromium smoke test passed. The
browser smoke ran with native tools disabled; it does not qualify the native
browser path. In isolated REMnux, the direct scanner-to-report test showed both
tools matching the process ID fixture and neither matching the constant
fixture. Both tools returned failed on the first clock attempt. On one clock
retry with the same limits, capa matched GetTickCount in 20.9 seconds and
Ghidra exceeded the 90-second subprocess timeout (95.9 seconds measured
including cleanup). No fixture was executed. Do not treat this as a full
native pass or connect REA on the strength of this run.

### Native browser verification after the import-only Ghidra fix

With the guest at loopback only and the verified read-only test media ejected,
headless Firefox exercised the normal dashboard entry point with both tools
configured. The clock fixture matched GetTickCount in both tools (64.6 s);
the process fixture matched GetCurrentProcessId in both tools (33.2 s); the
constant fixture returned no match from either (35.7 s). A non-fixture file
was rejected. These are elapsed browser check times from one lab run, not
performance guarantees. The browser smoke confirmed both local listeners
closed and no binary was executed.

Ghidra now reads import symbols without running auto-analysis. The capa
10.0.0 PE-only backend raised NotImplementedError in JSON mode on this
fixture, so the final code keeps the previously supported capa JSON backend.
The per-tool deadlines stayed at 30 and 90 seconds. Retesting the final code
locally yielded eight focused passes. No external REA connection was tested.

## Reporter verification

The tests cover the shipped opt-in mode and inject deliberately failing and
malformed local callbacks to verify that the static report survives. A
loopback Edge run with simulated static-tool outputs verified reporter off,
corroborated findings, no selection, failure fallback, and fixture rejection.
That run did not invoke native static tools or execute a fixture.

Run: `python -m unittest discover -s tests -p "test_local*triage*.py"`.
