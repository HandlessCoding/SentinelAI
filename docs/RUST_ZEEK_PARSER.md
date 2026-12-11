# Offline Zeek parser prototype

This CLI compares normalization of synthetic Zeek conn.log JSON only.
It reads stdin and returns versioned JSON Lines, one result per physical
line. It does not read captures, connect to a network or database, run a
sensor, emit findings, or change Python runtime behavior.

## Reproduce the checks

Use Python 3.12.3 with the repository's pinned SQLAlchemy and python-dotenv
dependencies. Rust 1.94.0 and its components are pinned in the crate.
From the repository root:

~~~sh
python -B -m unittest discover -s tests -p test_zeek_parser_reference.py
(cd rust/zeek-parser && cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings)
(cd rust/zeek-parser && cargo test --locked && cargo build --locked --release)
python -B -m verification.zeek_parser.compare rust/zeek-parser/target/release/sentinelai-zeek-parser
(cd rust/zeek-parser && cargo audit --deny warnings)
~~~

Install the pinned cargo-audit 0.23.0 with --locked and
--no-default-features before the audit. Dependencies resolve from crates.io;
the committed lockfile records registry checksums. The CLI uses Serde for
JSON serialization, serde_json for JSON validation and unrounded number
lexemes, and unicode-general-category 0.6.0 for Unicode 15.0 classifications
matching the reference. Audit advisories against the RustSec database.
No dependency is added to the API or worker.

## Contract and limits

For supported UTF-8, standards-compliant Zeek JSON, compare to the
connected-sensor value preparation on SentinelAI c77280f and the exact
Python 3.12.3 contract. The offline comparison projects IPv4-mapped IPv6
addresses to the hexadecimal representation used by the v1 goldens and
Rust parser; later Python patches may otherwise render the same binary
address with a dotted-quad suffix. This does not change the API, persisted
values, or sensor input. The pinned toolchain still applies to the benchmark.
The lower-level Python counter parser accepts unsigned values, but the stored
flow caps them at signed BIGINT; match the stored-flow range. Emit nanoseconds
and counters as decimal strings. Null, missing, and Zeek's dash do not become
zero. Apply different timestamp precision and duration rounding rules.

Input is capped at 64 KiB per complete line, including delimiters. The
offline framer reserves its 64 KiB buffer at construction and reuses it
between lines. An oversized line is discarded with bounded reads and one
rejection. A trailing fragment in this finite stream is rejected, not held
for completion as it would be in an active log. JSON parsing limits and the
UTF-8-only restriction are prototype boundaries, not changes to Python decoding. No invalid record
contents are echoed. Results do not include persisted source IDs, labels,
rule outcomes, or checkpoint state. Retrieval, replay, deduplication,
rotation and restart behavior remain entirely Python-owned.

## Benchmark

Run the comparison from the repository root on Linux with pinned Python
and an optimized Rust build:

~~~sh
python -B -m verification.zeek_parser.benchmark rust/zeek-parser/target/release/sentinelai-zeek-parser
~~~

Both CLIs inherit the same one-CPU affinity. One warm-up per size checks
every normalized result for semantic equality. Five timed pairs alternate
order; every result file must match its own implementation's warm-up
digest. Wall time includes startup, input, normalization, and output;
CPU and peak RSS come from Linux child-process accounting. Parsing JSON
for comparison and hashing output happen outside the measured interval.
The fixtures are deterministic synthetic rows at 10,000 and 100,000 lines,
including rejections, and the run output records the fixture digests,
all timings and the build fingerprint. This cannot establish live capacity,
end-to-end database speed, or detection quality.

### Candidate results

Debian 13 x86-64, one logical CPU, Rust 1.94.0 release build, pinned
CPython 3.12.3. Five alternating pairs per size, following warm-up:

| Synthetic lines | Matching accepted / rejected | Python median | Rust median | Throughput ratio |
| ---: | ---: | ---: | ---: | ---: |
| 10,000 | 9,656 / 344 | 2.256 s | 0.044 s | 51.4x |
| 100,000 | 96,552 / 3,448 | 8.006 s | 0.415 s | 19.3x |

At 100,000 lines, median CPU time was 7.774 s for Python and 0.406 s for
Rust. Linux child accounting reported median peak RSS of 58,192 KiB
and 30,344 KiB respectively; treat this as a harness-level measurement,
not parser heap usage. The shorter run includes proportionally more
Python process startup and imports; use the larger run for a more
representative prototype comparison.

The unit tests, 739-outcome CLI comparison, closed-pipe check, lint,
release build, workflow static validation, and RustSec audit passed
locally. The hosted Ubuntu GitHub workflow was not run for this local
candidate. The result warrants measuring a separately approved lab-only
adapter against the whole Python worker, not replacing it or deploying
the CLI. PostgreSQL, checkpoints, or live traffic were not exercised
by this benchmark.
