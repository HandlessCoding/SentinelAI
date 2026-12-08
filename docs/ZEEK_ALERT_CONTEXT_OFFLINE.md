# Exact DNS and TLS context: signed-in offline workflow

Use a dedicated loopback PostgreSQL database named `sentinelai_context_demo`;
do not point an offline preview at a production or normal developer database.
Use the documented hash-pinned Python environment and approved local model
package. Apply the ordinary SQL migrations to the demo database and configure
the application's normal local analyst sign-in with a demo-only password.

From this worktree, run `python -B -m verification.zeek_context_dashboard`
instead of the usual backend command. Start the frontend normally and sign
in. Open Alerts, then open either fixture alert. The ordinary API command
and ordinary uploads do not activate offline context. The demo launcher
refuses unauthenticated or incorrectly named database setups, keeps its
additional evidence table outside the shipped migrations, and binds only to
loopback. The launcher does not perform capture, network collection, or transfer.

## Data lineage

The fixture launch reads a fixed bundled synthetic scoring file and verifies
its canonical ordered-input hash before assigning hard-coded source flow
references. It scores those prepared records with the existing frozen model.
A saved finding, its verified offline evidence, and the other analysis
objects commit together. Existing idempotent replay does not mint another
alert or evidence row. A repeated upload using the regular API has no
authority to attach evidence, even if its prepared records are identical.

The read side emits sanitized evidence only in signed-in alert detail in the
opt-in fixture app. There is no evidence payload in alert lists or incident
exports. Missing, malformed or ambiguous evidence displays as unavailable.
DNS output accepts bounded synthetic .example questions only. TLS output is
limited to the recognized version and the observed handshake result; it
does not copy SNI, certificates or endpoint identity. A DNS question is not
proof of resolution or execution, and the feature never changes scores.

Run `python -B -m verification.zeek_alert_context` for the smaller fixture
join demo with no database. `verification.check_zeek_context_dashboard` and
`frontend/e2e/offline-flow-context.mjs` are the local signed-in verification
entry points and use a dedicated demo environment. See the development
instructions for the standard authentication and local database setup.

## Release boundary

This is a verified offline application workflow, not a live feature.
The bundled source links describe synthetic, pre-associated prepared
records; they do not establish that UNSW-NB15 features can be faithfully
derived from ordinary Zeek connection logs. Real-source linkage requires
verified input provenance and an approved field/retention scope. Legacy
deployed alerts have no verified link and are not backfilled. No production
migration, capture, or publication is authorized by this preview.
