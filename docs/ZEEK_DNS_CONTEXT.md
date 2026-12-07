# Offline DNS context prototype

Run `python -m verification.zeek_dns_context` from the repository root.
It uses only the supplied synthetic Zeek JSON logs and demonstration alerts.
It does not register an API route, capture packets, or write alerts.

A DNS question appears only when the alert and DNS entry share the same
capture ID and Zeek UID, and precisely one connection record has that key.
The fixture loader takes capture identity from the source directory, not
from a Zeek field. Duplicate questions are shown only once. Identical UIDs
in another capture, orphan DNS rows, ambiguous connections, and missing
questions do not add context. The prototype caps each sample file at 32
rows and 4,096 bytes per line; these are fixture limits, not ingestion limits.

Only matched logs can supply DNS questions; any context included in an input alert is ignored.

A question was observed, not necessarily resolved. It does not establish
what the client later connected to, prove intent, or alter an alert score.
No live data, database, dashboard integration, or detector changes were tested.
