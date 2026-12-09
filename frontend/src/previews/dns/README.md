# Offline DNS evidence preview

Use only the bundled synthetic examples. From the repository root, regenerate the
fixture with `python -B -m verification.zeek_dns_context` and save the output as
UTF-8 at `frontend/src/previews/dns/fixture-output.json`. The Python CLI is the
sole correlator; this preview never infers matches.

From `frontend`, run `npm exec -- vite --config dns-preview.vite.config.ts` and
open http://127.0.0.1:5192/dns-preview.html. Select **matched** and review its DNS
evidence, then try the deliberately ambiguous and unmatched examples. Scores are
the original fixture values. The separate loopback preview config has no API proxy,
and the regular production build does not include this HTML entry point.

No API, storage schema, scoring, or live ingestion changes. Persisted DNS evidence
would require a separate provenance, access-control, retention, and release design.

While the preview server is running, run `node src/previews/dns/check.mjs` from
`frontend` to check navigation, score preservation, and DNS evidence in Edge.
