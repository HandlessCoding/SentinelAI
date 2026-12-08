# Attach an offline fixture report to a local incident

This opt-in localhost preview attaches a minimized, already-generated fixture
report to one analyst-selected flagged alert belonging to an existing incident.
It does not scan or upload a file, call an outside service, persist diagnostics
or reporter prose, or claim that the fixture caused the network alert.

1. Configure the normal local analyst sign-in and a dedicated loopback
   PostgreSQL database named sentinelai_incident_handoff_demo. Use the existing
   vetted model setup and apply the normal migrations only to this local
   rehearsal database.
2. Run python -B -m verification.incident_handoff instead of the normal API.
   Run the frontend on its standard local origin and sign in. Open
   http://127.0.0.1:5173/api/incident-handoff in the same browser.
3. Enter the local incident UUID, select one of its flagged alerts, paste the
   JSON from an already-generated harmless fixture report, review the warning,
   check the explicit confirmation box, and attach. Reopen the same incident in
   the preview to see the most recent 50 attachments.

The preview sends only the fixture identifier, two tool outcomes and allowlisted
tracked symbols; the API independently verifies that contract. It rejects raw
payloads, path fields, arbitrary prose, unsupported inputs, unrelated alerts,
and missing confirmation. The store atomically records the exact incident and
alert, server-assigned UTC timestamp, and the single authenticated local
analyst role. That shared local role is not an individual identity. Retries of
the same canonical attachment return the original audit record instead of
creating another entry. Normal dashboard routes, incident exports, and hosted
data are unchanged. The separate table exists only in the dedicated
opt-in database and needs no production schema change.

A report is an analyst submission, not cryptographically attested as generated
by a particular tool. The preview accepts only the three approved fixture
identifiers and their declared symbol ranges. Nothing here makes claims about
a real file or a production capture.
