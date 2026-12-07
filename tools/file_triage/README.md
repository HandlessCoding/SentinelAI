# Offline File Triage prototype

This standalone dashboard does not mount routes in SentinelAI's normal API or
appear in its production frontend. It does not need a model or database.

1. On an isolated development machine, start the local-only dashboard from the
   repository root with the existing Python environment:
   `python -m tools.file_triage.dashboard`.
2. Open `http://127.0.0.1:5188`, select the supplied `fixtures/clock.pe.bin`,
   then click **Run file checks**. Do not run the fixture itself.
3. For real tool results, set `SENTINEL_TRIAGE_CAPA` and
   `SENTINEL_TRIAGE_GHIDRA` to absolute paths to the trusted local executable
   and the Linux Ghidra `analyzeHeadless` launcher, respectively, before
   starting the dashboard. If a tool is not configured its check is unavailable.

The fixture calls the Windows clock API and returns. It was built from the
included `clock.c` using MinGW GCC 15.1.0 with
`gcc -Os -s -Wl,--no-insert-timestamp -o clock.exe clock.c`.
It is stored with a non-executable extension to discourage accidental launch.
The dashboard accepts only the exact SHA-256 of this build. Do not submit
private files or malware. Static checks run against a temporary copy; the
app does not retain an investigation, send files off-machine, or execute them.
A rule finding is an inference from bytes, and Ghidra's symbol observation
does not establish execution or intent.

No REA, live traffic, database changes, or hosted deployment are in scope.

## Verification

Run `python -B -m unittest discover -s tests -p test_local_file_triage.py -v`.
To exercise the local browser with the tools unset, start the dashboard and run
`node tools/file_triage/browser-smoke.mjs` with `SENTINEL_TRIAGE_BROWSER` pointing
to a local Chromium executable. Unit and simulated results do not qualify the
native tool adapters; verify the real capa rule finding and Ghidra external
symbol on the isolated lab before treating the prototype as complete.

For the native check, use the guest browser and look for **File checks complete**.
Both tools should report GetTickCount: capa as a rule finding and Ghidra as
an external symbol. Use only the supplied fixture. Do not connect the lab to
a network to obtain dependencies; stage pinned packages on trusted read-only
media and eject it before the run.
