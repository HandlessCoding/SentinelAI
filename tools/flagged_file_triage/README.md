# Flagged-alert fixture checks

This standalone local lab is not mounted in SentinelAI's normal API and has
no live alert, capture, account, or database integration. It uses the
existing static analyzer and three harmless, digest-pinned fixtures, with
two allowed demo alert-to-file pairs:

- Flagged clock alert: `clock.pe.bin`.
- Flagged process alert: `process.pe.bin`.

A flagged alert without a file and a non-flagged alert are included as negative
cases. The server decides whether an alert is flagged and which digest is
authorized. Changing a browser label or filename cannot grant access.

## Try it locally

On the authorized isolated lab machine, at the repository root:

```text
python -B -m tools.flagged_file_triage.dashboard
```

Open [the local lab](http://127.0.0.1:5196/), select an alert, choose its
fixture from `tools/file_triage/fixtures`, then click **Run file checks**.
For native tool setup, follow the [existing static-fixture instructions](../file_triage/README.md).
If tools are unavailable or fail, the report shows that limitation.
Selecting an alert or file and opening the page do not initiate a scan.
Do not submit other files and never run the fixture.

Completed results can be reopened for the same exact file without rescanning.
The server retains only these bounded report objects in process memory, not
uploaded bytes; restarting clears them. An incomplete run is not cached and
can be explicitly retried. Concurrent requests are rejected while a scan is
in progress. The existing static report JSON can be viewed locally; it is
not automatically saved or attached to an incident.

The authorized POST response wraps the unchanged static report under `report`
and includes `complete` and `replayed` flags. The local prototype
does not authenticate a live user or prove a real file-to-alert association.
It never fetches a file, executes a fixture, changes a model, or sends data
off-machine. Live collection, real files, external reporting, and deployment
are not part of this lab.

Focused regression:

```text
python -B -m unittest discover -s tests -p test_flagged_file_triage.py -v
```

A real loopback Edge run with a mocked fixture scanner verified explicit
activation, successful match, report JSON, replay, and rejection of wrong
bytes or an unflagged alert. No native tools ran and no fixture was executed.
