# SentinelAI dashboard

## Run locally

Use Node.js 22.12 or newer and the existing Python virtual environment,
PostgreSQL service, and saved model package. Complete the
[database setup](DATABASE_SETUP.md) before starting the API.

From the repository root in the first PowerShell terminal:

```powershell
& .\.venv\Scripts\python.exe -B -m alembic upgrade head
& .\.venv\Scripts\python.exe -B -m uvicorn backend.main:app --host 127.0.0.1 --port 8001
```

In a second terminal:

```powershell
Set-Location frontend
npm.cmd ci
npm.cmd run dev
```

Open [SentinelAI](http://127.0.0.1:5173). The first terminal runs FastAPI on
port 8001. The second serves React via Vite on port 5173. Use Ctrl+C to stop
each service.

The browser sends requests to its own origin under `/api/`. The local Vite
proxy forwards these requests to `127.0.0.1:8001`, so this workflow needs no
FastAPI CORS exceptions. Both services bind to loopback. PostgreSQL and its
credentials are handled by FastAPI.

## Dashboard workflows

- **Overview** requests one database summary for totals, investigation
  coverage, seven calendar days in the browser's time zone, and the five
  newest alerts. It does not download alert pages to calculate the figures.
- **Alerts** searches and filters the full queue on the server, loading up
  to 50 matching rows at a time. Use **Load more** to continue. Open a row to
  retrieve its details from the alert endpoint. When signed in, open **Why
  this score?** to see factors that raised or lowered a new alert's model
  score. Older alerts and unsupported explanations display **Explanation
  unavailable**. An explanation describes the score, not proof or cause of
  an attack. The detail view shows the model probability for the suspected attack.
- **Network Traffic** displays offline imports and incoming Zeek flows.
  Recent activity, protocol counts, source health, and the first connection
  page refresh every five seconds in live view. **Next** and **Previous** use
  the same fixed set of flows while you browse. Select **Resume live** or
  apply filters to start a new view. Filter by protocol, capture or ingestion
  source ID, rule finding, or input kind. Choose **Recently ingested** to follow
  replay or sensor arrivals.
  Open a row for endpoints, timing, counters, reviewed ground truth, and
  rule and source details. The dashboard identifies recorded replay and
  connected sensor inputs.
  A recorded environment ID is capture provenance. The site identifies the
  authorized deployment scope, and the observation point identifies where
  the sensor saw the traffic.
  [Offline import](DATABASE_SETUP.md#import-reviewed-zeek-flows-offline) ·
  [Continuous replay and worker setup](DATABASE_SETUP.md#run-continuous-zeek-ingestion)
- **Incidents** opens the incident queue with Open and Investigating cases.
  Use **Incident filter** to see Resolved or All incidents, and **Load more
  incidents** when another page is available. The queue shows case summaries
  ordered by the last case update. Notes and linked alerts load only when you
  open a case. Refresh to see cases that moved while you were paging.
  Select **New incident** to enter a title and link unassigned alerts, or
  open an existing case to edit its title, description, or status.
- **Analyst Notes** uses the same queue. Open an incident to read its notes
  or add a note. In the local workflow, enter your analyst name with the note.
- **Analyze** offers **Manual JSON** and **CSV upload**. Manual JSON accepts
  pasted or imported JSON as either a `records` object or an array containing
  up to 2,500 prepared UNSW-NB15 records and 2 MiB. Requests are split into
  batches of at most 100 records. **Preview predictions** uses `/predict`
  for scores without saving. **Analyze and save alerts** uses `/analyze` and
  shows the backend receipts. If saving stops partway through, retry from the
  same Analyze page. Unchanged batches reuse their original idempotency keys.

To demonstrate, select **Load synthetic example**, preview the three
records, then save and open one of the returned alert links. Create an
incident from that alert, set its status to **Investigating**, and select
**View notes** to add a note. The example input is labeled synthetic. Its
saved detections are actual local database records and count toward the
overview figures. G7's API does not store a per-record source label for
those saved alerts.

The connection indicator reflects API health. A database request can
still fail independently and will display its own error on the affected
page. Refresh the dashboard after restoring the local service.

### Interpret predictions

At threshold 0.5, the frozen model falsely flagged **32.81% of normal rows**
on the official UNSW-NB15 test partition. The dashboard is a local analyst
prototype for prepared records. Live-network detection and alert volume
remain unvalidated. See the [model evaluation](FINAL_MODEL_EVALUATION.md)
and [reliability checks](RELIABILITY_TESTING.md).

## Upload and analyze CSV

1. In **Analyze**, select **CSV upload**. Choose or drop a CSV file. For a
   demonstration, use [the bundled synthetic CSV](../examples/unsw_nb15_inference.csv).
2. Review the validated record preview before selecting **Analyze CSV**.
   The dashboard scores each batch in order and reports progress by records
   completed. Review the total, normal, and suspected-attack counts, and
   inspect a record to see its features and attack probability.
3. Select **Save suspected alerts** to send the validated batches through
   the existing alert-management endpoint. Open a returned alert link to
   review the stored detection.

The upload accepts one comma-separated UTF-8 file with a header, up to
**2 MiB and 2,500 records**. Column order is flexible. All 42 model features
are required. The server ignores optional `id`, `label`, and `attack_cat`
columns, validates each record using the inference schema, and rejects
invalid inputs or a record too large to fit in a 2 MiB JSON request.
See the [prediction contract](MODEL_PACKAGING.md#prediction-contract).

`POST /csv/preview` takes the CSV as a raw `text/csv` request body.
It returns validated predictors and the scoring batch limit (currently
100). The preview step performs validation without fitting or scoring a
model. The dashboard uses one plan for scoring and saving, limited by row
count and the UTF-8 size of the encoded JSON body. It splits only oversized
row windows. Batches that fit keep their previous keys, and split parts have
stable keys. Before saving a split window, the dashboard sends the original
CSV to `POST /csv/receipts` to recover matching receipts saved before the JSON
limit. This lookup checks the previous request digest and makes no writes.
`/analyze` commits each requested batch independently. After a
failed request, retry to obtain the receipt for a batch that already committed
and continue saving the remaining records. Re-uploading the same predictors
in the same order uses the same keys after a reload.

## Resumable CSV development mode

This experimental workflow requires analyst authentication, the additive
upload-job migration, and a separate worker process. It is disabled in the
hosted demo. In an isolated development instance, enable
`SENTINELAI_UPLOAD_JOBS=enabled` for FastAPI and
`VITE_SENTINELAI_UPLOAD_JOBS=enabled` for the frontend. Run the worker with
`python -m backend.upload_job_worker` against the same development database.

The browser fingerprints the original file with bounded memory before sending
it. The worker starts scoring as chunks arrive. New clients opt into 100 records
and 10 MiB per CSV chunk; older jobs keep their saved 2 MiB framing. To resume,
choose the same file. The browser checks the saved prefix's row count and sends
only the remaining chunks. Pause keeps the one unfinished slot reserved until
scoring completes or the analyst discards it.

For an upgrade in a development instance, stop the old API and worker, apply
migration `0007_upload_checkpoint`, then start the matching API and worker.
Do not run mixed worker versions: the old worker uses a different lock order
and does not update the new progress counters. On rollback, leave resumable
uploads and the worker disabled until progress has been reconciled. Downgrading
the schema does not restore discarded pending data or omitted unflagged results.
For release readiness and recovery, see the [resumable CSV runbook](RESUMABLE_CSV_RELEASE_RUNBOOK.md).

Use synthetic data for this development mode. Deploying it on shared hosting
requires a storage and retention policy, an operational worker deadline, and
one-job-per-analyst ownership if the system moves beyond a single account.

## Build and test

From `frontend/`:

```powershell
npm.cmd test
npm.cmd run build
```

From the repository root with the saved model and test database configured:

```powershell
& .\.venv\Scripts\python.exe -B -m unittest discover -s tests -v
```

The frontend suite covers backend errors and recovery, statistics, search
and filters, paging, request validation, idempotency, investigation actions,
and CSV workflows. Python tests cover CSV validation and limits using
synthetic records. This dashboard operates on prepared feature records
through the local API.
