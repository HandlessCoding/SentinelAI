# SentinelAI Power of Ten audit

Baseline: `f3385a1e1a2e992f3126435e0a6ed8909f42be98` (GitHub `main`,
2026-12-06). Reference: [Holzmann's original Power of Ten paper](https://spinroot.com/gerard/pdf/Power_of_Ten.pdf).

## Coverage and limits

The repository-wide inventory covered 188 tracked source files: 156 Python,
22 JavaScript/TypeScript, four Rust, and six shell/PowerShell. All tracked
Python files parsed for the static inventory, and all 22 JavaScript and
TypeScript files parsed without syntax diagnostics. Manual review concentrated on
request and CSV limits, resumable job handoff and persistence, browser
paging and streaming, Zeek worker budgets, offline Rust framing, and CI.
The inventory includes migrations, research, tooling and tests; it is a
screening pass, not an exhaustive proof of runtime behavior. It does not
establish transitive recursion, exact heap usage, or worst-case timing.
Production, model artifacts, and sealed evidence were not changed or run.

## Rule-by-rule results

| Rule | Evidence and judgment |
| --- | --- |
| 1. Simple control flow | No direct same-name bare-call candidates in the Python syntax-tree scan. Dynamic and indirect calls were not proven acyclic. Upload, inference and persistence are separate; that separation should survive cleanup. |
| 2. Bounded work | JSON and normal CSV preview enforce byte and row budgets. Zeek reads bounded byte/row batches and polls with an explicit stop event. Resumable CSV rejects a 101st row before batch validation and bounds each CSV chunk at 10 MiB. Browser chunk retries have a fixed attempt budget. Background workers and file traversal are intentionally not fixed-duration; inspect cancellation and per-iteration work separately. |
| 3. Bounded memory | The browser reads blocks and upload chunks have byte and record ceilings. Python collections, browser objects, and the Rust framer's vector allocate at runtime; there is no literal post-initialization allocation ban or measured whole-process heap bound. |
| 4. Short functions | The Python baseline contained 21 functions over 60 physical lines (10 in ML, two in tooling, three in tests, six in verification; none in the backend). This counts physical spans, not statements. No arbitrary language-wide line cap; split long functions when changing their behavior, not to achieve a number. |
| 5. Meaningful invariants | API validation, model-shape checks, database constraints, and rollback tests enforce selected guarantees. No per-function assertion density target. Explicit input errors and invariant failures are preferable to blanket assertions. |
| 6. Small scope | Request and transaction locals own most reviewed transient data. The application intentionally shares model state and the browser uses refs for cancellable work; ownership matters more than forcing either into new local copies. |
| 7. Inputs and failure results | Prediction request shape, byte accounting, upload ordering, replay conflicts, score count, and persistence failures have explicit handling. PostgreSQL concurrency behavior is a separate test from SQLite route behavior. |
| 8. Simple conditional compilation | No tracked C or C++ files in this source inventory. Runtime feature flags are the closest analogue: resumable uploads are opt-in and both authentication and lifecycle must be verified separately. Rust target/test attributes are not C preprocessor rules. |
| 9. Restricted pointers | No tracked C or C++ targets for the literal rule. The tracked Rust parser forbids unsafe code; this is not a claim about transitive dependencies or the native Python model libraries. |
| 10. Automated checks | CI has Python lint, scoped Pyright, frontend lint/type/build/tests, and a Rust workflow denying Clippy warnings. Previously advisory frontend warnings and backend complexity violations now block the relevant CI jobs. |

## Follow-up decisions

- Preserve the large-file resumable workflow. The ordinary 2 MiB/2,500-row
  preview limit does not apply to a whole resumable job. Its requests are
  bounded independently. An instance-wide slot and the existing eight-chunk
  backpressure bound temporary work, and the job stores its progress counters
  without summing past chunks on each poll. Compact receipts and flagged
  findings still grow with history. A worker deadline and an overall storage
  quota would need a separate design and approval before shared hosting.
- Browser legacy alert fallbacks can accumulate multiple pages. Replacing
  them with bounded paging affects older API compatibility; define the
  replacement and its regression test before removing that behavior.
- The offline Rust reader keeps retained bytes bounded but drains an
  oversized line to newline or EOF to recover the next record. A hard
  per-call work bound would change that recovery contract and needs separate
  parity tests and approval.
- Do not retrofit the frozen model or historical research to satisfy style
  metrics. Upgrade advisory checks only after establishing a reviewed
  baseline, and don't claim strict safety-critical compliance for the
  current application.


## Follow-up on rules 4, 5, and 10

- The required Python job now fails on complexity over 10. Required
  frontend checks fail on lint warnings, any reported JavaScript dependency
  advisory, or Pyright warnings. Explicit Bash shells propagate failures in
  multi-command and piped steps. Existing required job names are unchanged.
  Benchmark setup and correctness must pass; elapsed times have no pass
  threshold and are not reported as a passed performance check.
- Backend refactors separate CSV decoding, Zeek batch preparation, and
  checkpoint transitions. Two runtime checks reject impossible parser
  results before database updates: a cursor outside the existing byte window,
  or more rows than the existing batch limit. Neither limit was changed.
- Research refactors separate collection, counting and report preparation.
  Their assertions verify that record and vector counts reconcile. These,
  together with the backend rollback checks, are an incremental adoption,
  not a claim of achieving an average of two assertions in every module.
- Six long functions in frozen or benchmark-sensitive ML paths were left
  unchanged. The line-count guideline is a review prompt, not a reason to
  rewrite protected research.
- For rule 3, prior allocation is practical for
  an owned fixed-size buffer, for example the offline Rust framer's retained
  bytes. It does not remove later allocations from JSON decoding, model
  inference, Python objects, browsers, or third-party libraries. No allocator
  or memory-management behavior was changed.

The working-tree syntax inventory after the refactors found no backend
Python functions over 60 physical lines. Six long ML functions and six
G37 verification functions remain where changes could affect frozen
evidence, timing, or lab isolation. Some React components, test cases and
tooling functions also exceed the physical-span guide; the current frontend
complexity gate passes without suppressions. No repo-wide assertion density
claim is made.

## Rule 2: resumable upload boundaries

Resume starts after the highest committed ordinal; the browser verifies the
original file and reads past saved chunks locally. No whole-file preview cap was
added to resumable uploads. Completion includes scoring. Manual discard frees
the slot and leaves saved findings alone. See [upload architecture](ARCHITECTURE.md#opt-in-resumable-csv-uploads)
for the bounds and compatibility behavior.

Check the pull request's test results for exact-head evidence. The local audit and
refactors did not require production, model evaluation, or sealed benchmarks.
