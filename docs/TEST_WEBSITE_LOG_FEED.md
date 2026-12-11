# Test website log feed

This first connector is a loopback test workflow. A company administrator
connects one feed in the test workspace and receives a one-time token.
The browser is only for administering the source; the test website or
fixture sender presents the token to the ingestion endpoint. A token
belongs to exactly one company workspace. Disconnecting revokes it.
Reconnecting issues a new token and retains the existing event IDs.
Never place the token in a URL, website code running in a visitor's browser,
capture, or application log.

## Version 1 input

The sender submits at most 100 structured events per batch. A stable event
UUID and a timezone-aware event time are required. Retained fields are the
event ID, event time, HTTP method, route label, integer HTTP status, and an
optional enumerated sign-in outcome. The approved route labels are
`home`, `sign_in`, `status`, and `other`. Map to those labels at the
source rather than transmitting URLs. Bodies, query strings, cookies,
credentials, IPs, free-form headers, and other fields do not enter the
event store. Keep these fields out of the sender's payload as well.

An identical retry returns a duplicate count and does not create a new
event. Reusing an ID with different retained fields rejects the entire
batch. The sender can submit an empty batch as a heartbeat without
manufacturing traffic. A healthy feed has a committed heartbeat less than
five minutes old. A connected source with no fresh heartbeat is delayed;
a missing or revoked source is disconnected. Health is based on when the
server receives a valid batch, not on event timestamps or traffic volume.

During milestone verification, only synthetic logs are used and records are
kept only in the disposable test database. No production retention period,
customer connector, or production identity setup is enabled. Resolve
retention and operational limits before accepting live website logs.

## First website rule and local acceptance (T3)

The test alert groups explicitly reported failed POST sign-ins with a 4xx status by workspace,
source (one per workspace), outcome, and fixed five-minute UTC event-time slot.
At three distinct matching events it creates one high-priority review alert.
A generic 401, a successful sign-in, and a different outcome or slot do not
join that group. The threshold and severity are lab defaults, not validated
operating points. No identity is collected; a group need not be one person or
one attack, and its evidence cannot confirm compromise.

Up to 15 minutes late and up to 30 seconds ahead of server receipt is eligible
for grouping. Other records can still be ingested but cannot generate live
alerts. Accepted matching records can update an earlier eligible slot; exact
retries cannot change counts or bypass freshness. Fixed slots are deterministic
across restarts but can split activity that straddles a slot boundary.

The local dashboard should show qualifying updates within 10 seconds of the
successful receipt, without a manual refresh (two-second dashboard polling).
Measure with synthetic records only. The analyst can read paginated normalized
evidence, with no disposition, blocking, or email from this ticket.

## High-alert review policy (T4)

The company admin chooses 1–10 distinct eligible reviewers (default: 1).
A high alert keeps the minimum in force when it first becomes high as a
floor; a higher current policy also applies. Lowering the policy never drops
below that floor or automatically completes any action. If staffing cannot
meet the requirement, the alert stays open until enough reviewers are granted
permission. This is safer than a current-policy-only rule while still letting
admins change the minimum for new alerts.

Any company member may add a note or suggest a disposition. An active,
explicitly authorized reviewer must approve the exact proposal. New proposals
invalidate prior approvals, revoked permissions invalidate pending votes,
and duplicate or concurrent approvals cannot count twice. No free-form notes
or reasons should contain raw HTTP data or credentials.

## High-severity notices (T5)

The fixture-only company profile can configure up to 20 explicitly eligible
reviewers as test inbox recipients. Crossing high for the first time queues
one notice per eligible configured account in the evidence transaction. No
backfill or repeat notices when a group grows. Delivery is a separate
transaction after ingestion, and rechecks recipient eligibility. A failed
delivery stays visible, with a bounded local retry button for admins.
Test inbox messages are generic and link to the authenticated review screen.
No external email, email addresses, credentials, SMTP, or provider integration
are used; the default app does not mount the test inbox.

## Website cases and reviewed reports (T6)

A signed-in admin or analyst explicitly opens one case per alert. Reading an
alert never creates one. The report template is sign-in activity or Other /
Unknown. Site label, UTC window, event count, and the scoped alert link are
snapshotted at case opening. Later events remain visible in the live alert;
they do not silently change the reviewed report. This workspace path does not
reuse the unscoped legacy incidents table.

The analyst must explicitly confirm a verdict, impact (including Unknown)
and next action; none is inferred from a rule match. An analyst can approve
attaching a server-generated redacted summary with no event IDs, account data,
IP addresses, exact timestamps or raw HTTP. Arbitrary files and external
sharing remain out of scope. Case closure requires a reviewed report and an
already approved close or dismiss action on the linked high alert. It never
changes alert disposition or acts on the website.
