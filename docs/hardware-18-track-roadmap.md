# FINAL CHECKPOINT — GA-01–GA-18 COMPLETE (2026-12-08)

**18/18 tracked areas are formally DONE according to their explicit acceptance criteria.**
Final report: [`docs/hardware-18-track-final-report.md`](hardware-18-track-final-report.md).

This checkpoint does not convert static evidence into runtime MCU proof and does
not reactivate historical Wyse/Precision/Supervisor workers. Detailed exact-head
evidence remains in the formal acceptance sections below.


## POST-ACCEPTANCE CHECKPOINT — shared exact-head Ghidra build and superseded-run cancellation (2026-12-15)

GA-01–GA-18 remain **18/18 DONE**. This package reduces duplicate CI work while
preserving exact-head artifact identity and isolated real-Ghidra assertions; it
does not change product evidence semantics or hardware/Apply authority.

- [PR #668](https://github.com/bogkom/GhidrAssist/pull/668), exact final HEAD
  `5158821c03ebcd45dffa1e3d01f6aa7fcc2e4978`, **24/24 pull-request
  workflows SUCCESS**, squash-merged as
  `ba589fc783aed0a4e00b0805c61e168ab7e33aa2`. The merged master SHA
  independently completed **7/7 push workflows SUCCESS**.
- A new `shared-ghidra-headless.yml` builds the extension once with Java 25
  against SHA-verified Ghidra 12.1.4 PUBLIC, records the extension SHA-256 and
  supplies that exact artifact/digest to 22 reusable headless suites. Each
  consumer verifies the downloaded ZIP digest/integrity before its own isolated
  Ghidra assertions; direct/manual execution retains a bounded local-build
  fallback.
- Pull-request concurrency is keyed by workflow plus PR number and cancels only
  older revisions of the same PR/workflow. Non-PR events use unique
  `github.run_id` groups, so push and manual `workflow_dispatch` runs are not
  coalesced or silently replaced.
- The change addresses a measured failure mode: one multi-commit Hardware PR
  accumulated several superseded 48–53-workflow waves, causing hundreds of
  obsolete queued runs and repeated Maven Central HTTP-429 failures before
  product compilation. The new shared build/concurrency boundary reduces both
  duplicate dependency resolution and stale-run pressure without relabeling
  cancelled/failed SHA results as PASS.

**Scope/limits:** this is GitHub Actions scheduling/build-artifact hardening.
Exact-head acceptance, Ghidra archive pinning, Java25 compilation and each
suite's real-Ghidra assertions remain required. It does not guarantee external
service availability, prove firmware execution or physical hardware state, or
grant Review/Apply authority.


## POST-ACCEPTANCE CHECKPOINT — GA-14 exact Analyze revision capability (2026-12-15)

GA-01–GA-18 remain **18/18 DONE**. This package prevents stale Hardware Analyze
reports from being detached into GA-14 firmware-comparison snapshots with a
reconstructed or unrelated revision token. It hardens static evidence identity;
it does not add runtime MCU certainty or write authority.

- [PR #666](https://github.com/bogkom/GhidrAssist/pull/666), exact final HEAD
  `a075f948052c6f1e3b860e05b15e940fbee8691d`, **32/32 pull-request
  workflows SUCCESS**, squash-merged as
  `670144fccbefe7de2fcdb7d937f801f7fd20b962`. The merged master SHA
  completed **16/16 push workflows SUCCESS**; one GA-01/11 actual-Ghidra job
  initially exhausted the bounded Maven Central HTTP-429 retries before product
  compilation, and only that job was selectively rerun on the unchanged master
  SHA before the 16/16 result.
- `HardwareInventoryService.Report` now carries a non-owning weak capability
  bound to the exact `HardwareAnalysisRevision` object supplied to
  `scan(..., revision)`. A newly reconstructed token is rejected even when it
  names the same Program identity, modification number, language, original
  executable SHA metadata and explicit MC68332-selection state.
- Snapshot-capable callers capture one revision token before Analyze, pass that
  same object through the explicit scan overload, retain it while the report is
  in use and pass the same object to
  `HardwareFirmwareSnapshotFactory.capture(...)`. The convenience scan
  overload remains report-only: its internal token is intentionally not
  reconstructible after return.
- The full inventory scan checks revision freshness both before analysis and
  immediately before report construction, so Program edits after the CFG stage
  but during Listing/XREF/reconciliation cancel the scan instead of publishing a
  mixed-revision report. The existing active-Program publication fence in the UI
  remains a separate final guard.
- Deterministic Java21 tests reject reconstructed-equivalent, cross-Program,
  changed-modification, changed-profile and missing tokens. The real two-Program
  Ghidra 12.1.4 regression passes the exact original token and explicitly
  rejects reconstructed-equivalent, cross-Program and stale-modification
  snapshot attempts before comparing the two isolated Programs.

An earlier candidate binding compared only revision values. Review correctly
identified that public `HardwareAnalysisRevision.capture(...)` could reconstruct
an equivalent stale token; that candidate was superseded and its earlier CI
results are not reused as acceptance for the final capability model.

**Scope/limits:** the revision still carries Ghidra's original executable SHA
metadata, not a fresh digest of edited Program database contents. The capability
fence does not prove instruction execution, active SIMCR/MM, VBR/ISR state,
physical chip-select wiring, MCU identity or authorize production Apply
operations.


## POST-ACCEPTANCE CHECKPOINT — shared exact-head Ghidra build batch 2 (2026-12-15)

GA-01–GA-18 remain **18/18 DONE**. This package extends the #668 exact-head
shared extension artifact to four additional real-Ghidra pull-request suites
without changing their product assertions or manual execution path.

- [PR #669](https://github.com/bogkom/GhidrAssist/pull/669), exact final HEAD
  `8bc6a552f3d37eefd668ebd3d2fcd7549a01c5ba`, **3/3 top-level
  pull-request workflows SUCCESS**, squash-merged as
  `b56176e52ae270877040e1e76666139375db3fbe`.
- The shared workflow completed **28/28 jobs SUCCESS**: one exact-head Java25
  extension build plus all selected reusable jobs. The four newly migrated
  consumers all passed their existing genuine-Ghidra assertions:
  GA-14 two-Program comparison, GA-11 baseline vectors, GA-05/08 pointer
  Review/Apply/Undo/Redo and GA-13 cross-JVM receipt persistence. In each
  consumer the local buildExtension fallback was skipped because the
  SHA-256-verified shared artifact was supplied.
- Each reusable consumer still independently fetches/verifies pinned
  Ghidra 12.1.4 PUBLIC, requires exactly one extension ZIP, checks the
  caller-provided 64-hex SHA-256 against the downloaded artifact and validates
  ZIP integrity before invoking the unchanged isolated-Ghidra test.
  `workflow_dispatch` remains available and retains the prior bounded local
  build fallback when no shared artifact is supplied.
- The GA-17 source/negative-control workflow and the formal Hardware Analysis
  extension integration workflow both passed on the same PR HEAD. The merged
  master SHA is workflow/docs/source-contract-only and has no matching
  push-triggered workflow, so **0 push workflows is expected** for this merge.

**Scope/limits:** this is CI build deduplication and exact-artifact transport
hardening. A shared extension artifact does not let one suite certify another
suite's assertions, does not weaken exact-head acceptance, Ghidra/Java pins,
firmware/runtime hardware claims or Review/Apply controls.


## POST-ACCEPTANCE CHECKPOINT — sealed evidence receipts and Automation temp identity (2026-12-15)

GA-01–GA-18 remain **18/18 DONE**. This package closes several in-process
construction/relabeling paths around derived static evidence and hardens local
Automation readiness-file cleanup. It does not add runtime MCU certainty or
write authority.

- [PR #653](https://github.com/bogkom/GhidrAssist/pull/653), exact HEAD
  `a48c6fefa02702b81785d8737c7a54cf4d0034b3`, **27/27 pull-request
  workflows SUCCESS**, squash-merged as
  `1a881b9e24f2ad4f24317248e0f0e4d86709ee53`. Derived PDF-page and
  reviewed bit-layout witnesses are sealed behind their canonical source
  constructors; externally reconstructed records cannot borrow publisher/source
  receipts.
- [PR #658](https://github.com/bogkom/GhidrAssist/pull/658), exact HEAD
  `1247da7e4ce37adcbd1a6fae9f9700b61ff91f05`, **29/29 SUCCESS**,
  squash-merged as `43b6561d2017fe38c189c97290082c9e523263fd`.
  CSBAR Review candidates/receipts now remain derived from the guarded source
  review path instead of arbitrary public receipt construction.
- [PR #659](https://github.com/bogkom/GhidrAssist/pull/659), exact HEAD
  `0eb18ac42b17a5127e1cf56270a292e53b172a9f`, **34/34 SUCCESS**,
  squash-merged as `0d28788f5c1bfd1e727f2fa67f1577ed7c6fded5`.
  Function, pointer and combined GA-13 rename-audit receipts are sealed while
  retaining read-only audit visibility and Review/Apply/Undo boundaries.
- [PR #644](https://github.com/bogkom/GhidrAssist/pull/644), exact HEAD
  `5357e37f2d9bbc104e657474d5e86d3580987ac3`, **9/9 SUCCESS**,
  squash-merged as `86cebd17d7b7e97dfa4d9b09cac081c60e658c81`.
  Automation readiness temp cleanup is tied to the original file identity and
  recorded metadata. Deterministic races prove that same-size foreign
  replacements, including replacement of both temp/final names, are never
  deleted as if they were the publisher-owned temp file.
- [PR #664](https://github.com/bogkom/GhidrAssist/pull/664), exact HEAD
  `44b567b29c4f0580b013794178afb2c20b986df2`, **27/27 SUCCESS**,
  squash-merged as `61b92fee32702bf4943e109d4147ce5b0dce112e`.
  Derived decoded STORE/MOVEC site inventories can no longer be minted as
  complete outside the bounded `HardwareDecodedEffectSites.collect(...)`
  path before RESET correlation.
- [PR #665](https://github.com/bogkom/GhidrAssist/pull/665), exact HEAD
  `fa1a974b0aa7ec43ac953c75a81bc0d63d5c59f7`, **32/32 SUCCESS**,
  squash-merged as `934a9ca53c2af7c9f061e41626709a7000fd33c1`.
  The canonical GA-10/16 bitfield source-ledger report is private-construction
  and can only be issued by the built-in profile/source inspection path; raw
  validated citation rows remain public inputs. The sealed-ledger, RAG/PDF
  integrity and official MC68332 PDF/folio gates all passed on the exact HEAD.

Several initial exact-head genuine-Ghidra jobs above were blocked before product
execution by Maven Central/repo1 HTTP 429 dependency throttling. Only failed
jobs were rerun on the same HEADs; deterministic product failures were fixed
before rerun (notably the readiness cleanup inode/fileKey-reuse race).

**Scope/limits:** these are construction-integrity, static-source and local
filesystem-safety fences. They do not prove instruction execution, active
SIMCR/MM, VBR/ISR state, physical chip-select wiring, MCU identity, or authorize
production Apply operations.


## POST-ACCEPTANCE CHECKPOINT — canonical Hardware RAG register vocabulary (2026-12-11)

GA-01–GA-18 remain **18/18 DONE**. This package removes duplicated retrieval
vocabulary and strengthens exact-site isolation; it does not add device
semantics, runtime state or write authority.

- [PR #584](https://github.com/bogkom/GhidrAssist/pull/584), exact HEAD
  `a5146e68fa1998d3c85951e6e0d4975e8ecb0736`, **29/29 pull-request
  workflows SUCCESS**, squash-merged as
  `977322fcc3b49beaebbe3572ca386218014c2295`. Focused Hardware RAG now
  derives its exact register-name vocabulary from the same 237-row
  `HardwareProfiles.mc68332()` profile used by Analyze, with VBR retained as
  the separate CPU-control-register token. The previous hand-maintained
  SIM/TPU/QSM regex catalogs are gone. Report-site matching binds the row's
  first canonical register before comparing it with the requested set, so a
  requested name mentioned later in an operand/comment cannot relabel a
  different row. The dependency-free Java 21 regression builds one report
  containing all 237 profile names simultaneously; every direct query must
  return exactly one correct PC, with explicit RR/TR/CR and TPU_CH prefix
  collision checks plus an embedded CR15-in-QSMCR negative case.
- The first candidate test run correctly **FAILED** before product execution
  because the new Java regression reused an existing local variable name;
  that test-only compile error was corrected on the final HEAD. On the final
  HEAD, one genuine-Ghidra workflow was externally blocked by Maven Central
  HTTP 429 through all four bounded dependency attempts. Only that failed
  workflow was rerun on the same exact HEAD; its extension build and genuine
  Ghidra 12.1.4 integration then passed, producing the final 29/29 set.

**Scope/limits:** this is source/retrieval consistency hardening. Exact name
selection does not authenticate device identity, decode additional bitfields,
prove execution or peripheral state, or authorize Review/Apply.

## POST-ACCEPTANCE CHECKPOINT — GA-17 retry attestation and report capability accuracy (2026-12-11)

GA-01–GA-18 remain **18/18 DONE**. These changes harden GitHub Actions
dependency-throttle recovery and correct a stale read-only report limitation;
they do not widen runtime-hardware claims, Review/Apply authority or accepted
device semantics.

- [PR #578](https://github.com/bogkom/GhidrAssist/pull/578), exact HEAD
  `c77a3d9f7a7f3051e1ba210a35d6f5f54e1c1838`, **43/43 pull-request
  workflows SUCCESS**, squash-merged as
  `fa426733d9c99aed497ecd4cd3f5c56426506004`. Pure dependency-resolution
  HTTP 429 recovery is bounded to four Gradle invocations with 15/30/60-second
  cool-downs. Compiler/test/configuration/authentication/TLS failures and mixed
  429 plus non-transient errors still fail after one invocation.
- [PR #579](https://github.com/bogkom/GhidrAssist/pull/579), exact HEAD
  `1021bdddb5c6893b2e421ffdb67967eb0f7eb4b1`, **43/43 pull-request
  workflows SUCCESS**, squash-merged as
  `66cf482bec9e93f285f4f9a3146476a8268bc2f8`. The retry helper now
  independently attests exactly one canonical Gradle 9.7.1 URL, one official
  distribution SHA-256 and one prepared `networkTimeout=120000`,
  `retries=2`, `retryBackOffMs=1000` policy before invoking Gradle.
  Duplicate/conflicting properties or a skipped bootstrap fail closed. Two
  first attempts were externally throttled by Maven Central through all four
  bounded retries; only those two failed workflow runs were rerun on the same
  exact HEAD and then passed, while the other 41 remained unchanged PASS.
- [PR #580](https://github.com/bogkom/GhidrAssist/pull/580), exact HEAD
  `ffdc63cc20638fbd050ceb5098632b91cc0e86f1`, **41/41 pull-request
  workflows SUCCESS**, squash-merged as
  `c7a5f69daf085d6738d30b878a194ff8a97bf9ed`. Full Evidence no longer
  claims that constant propagation across register pointers, indirect writes
  and interprocedural paths does not exist. It now distinguishes the direct
  Listing table from the separately bounded CFG/P-code and interprocedural
  provenance analyses, while keeping unknown aliases, loops, truncated graphs
  and unresolved flows explicitly UNKNOWN. A real Ghidra 12.1.4 CodeBrowser
  regression rejects the obsolete blanket sentence.

**Scope/limits:** CI retry changes affect only isolated GitHub Actions. The
report wording change describes existing static capabilities; it does not prove
instruction execution, active SIMCR/MM, VBR/ISR state, physical chip-select
mapping or absence of unknown writes.


## POST-ACCEPTANCE CHECKPOINT — bounded Automation and sourced-report hardening (2026-12-09)

GA-01–GA-18 remain **18/18 DONE**; this checkpoint records post-acceptance
GA-10/12/16/18 transfer/API and sourced-report correctness hardening and does
not widen any acceptance claim or write authority.

- [PR #488](https://github.com/bogkom/GhidrAssist/pull/488), exact HEAD
  `05ecfa6093a4f7ad986669a3c521baa255b9d8c1`, **7/7 pull-request workflows
  SUCCESS**, squash-merged as
  `fec121637881894455393187b7838bd070c0aae5`. `function.xrefs` now exposes
  every reference actually visited inside its existing 8192-reference scan
  budget (offsets 0..8191), reports `total_is_lower_bound` when source exists
  beyond the bounded scan, and never advertises an unusable terminal cursor.
  Real CodeBrowser/Bearer RPC regression covers post-8000 access and rejects
  offset 8192.
- [PR #489](https://github.com/bogkom/GhidrAssist/pull/489), exact HEAD
  `59970270c4486ce08f37d66b503907911e625ec9`, **10/10 pull-request workflows
  SUCCESS**, squash-merged as
  `9404f7b2624d47611980742364fe65ba7092dc62`. `listing.range` now exposes
  all offsets 0..4159 already reachable inside the historical worst-case
  `4096 + 64` decoded-instruction traversal, without increasing the scan
  budget. It reports visited/known/lower-bound/truncation state and terminates
  at the last retrievable page instead of returning a cursor rejected by its
  own API. Real Ghidra 12.1.4 CodeBrowser/Bearer RPC covers offset 4097 and
  rejection of 4160.
- The dead-cursor audit after #488/#489 found no equivalent cursor defect in
  `analysis.paths`, `function.mmio.refs`, report/export, source-pair,
  Agentic findings/history, MMIO or Review pagination: their retained-row
  bounds include a legal terminal offset and their existing loss/generation
  receipts remain intact. A separate transport-boundary audit then found that
  report/export paging could split a Java UTF-16 surrogate pair before the
  page was serialized to JSON/UTF-8; this was not a dead-cursor defect.
- [PR #491](https://github.com/bogkom/GhidrAssist/pull/491), exact HEAD
  `a97c234d2af03b7a2a649794a9782443c125e216`, **43/43 pull-request
  workflows SUCCESS**, squash-merged as
  `5742b2a9a0d7fa8e291b44bec78ab1af27afc6eb`. `analysis.report` /
  `analysis.export` now preserve UTF-16 code-point boundaries before
  JSON/UTF-8 transport, reject a continuation cursor inside a surrogate pair
  and malformed UTF-16, and publish exact `returned_characters` /
  `next_offset` receipts that the CLI validates before stitching a
  checkpoint. Java 21 unit regressions cover surrogate boundaries and
  per-page UTF-8 round trips; Python regressions cover receipt tampering and
  malformed text; exact-head Ghidra 12.1.4 / Java 25 build, real CodeBrowser,
  report-set/checkpoint and JSON-RPC/CLI regressions all passed. One
  review-copy run initially hit Maven Central HTTP 429 while resolving
  unrelated dependencies; a single failed-job rerun on the **same HEAD**
  succeeded without a code change and the final exact-head set is 43/43
  SUCCESS.
- [PR #493](https://github.com/bogkom/GhidrAssist/pull/493), exact HEAD
  `daeef0d1a81f4dc76fc65789155f62ad2836a39d`, **6/6 pull-request workflows
  SUCCESS**, squash-merged as
  `00843e470b781bff074dba81811674817c6137df`. The Decompiler's existing
  262144-code-unit retention cap and every positive-size
  `decompiler.status` page now reuse the same Unicode-safe boundary used by
  report/export. A cap/page never publishes half of a supplementary code
  point before JSON/UTF-8 transport; a cursor inside a pair, malformed
  retained UTF-16, or a one-unit page that cannot contain the next
  supplementary code point fails closed. `offset_unit=utf16_code_units`
  makes the legacy Java-`String` coordinate system explicit, while
  `limit=0` remains a status-only poll. The full Java25/Ghidra 12.1.4
  integration build passed, including the production
  `GA18VerifyDecompilerTaskBinding` real-Ghidra synthetic regression
  expanded from 8 to 16 assertions for Unicode page boundaries, malformed
  data and the retention-cap boundary; ReAct/CLI, review-copy and GUI/CodeBrowser
  workflows also passed on the exact HEAD.

- [PR #495](https://github.com/bogkom/GhidrAssist/pull/495), exact HEAD
  `45a1f9d8df42ecb6865776f17e76f2df39d34107`, **10/10 pull-request
  workflows SUCCESS**, squash-merged as
  `c74f9affaf02b5ffb7d5d4ff3c127e32929feb8e`. GA-12/15 Agentic text
  bounds now use the same Java UTF-16-unit semantics across ReAct prompts,
  persisted Review excerpts and the Python CLI. Supplementary code points are
  never split at the 1000/2000/512-unit boundaries; malformed retained UTF-16
  fails closed. Deterministic Java21/Python regressions, real CodeBrowser,
  review-copy, ReAct/CLI and the full Java25/Ghidra 12.1.4 integration build
  all passed on the exact HEAD.
- [PR #496](https://github.com/bogkom/GhidrAssist/pull/496), exact HEAD
  `ced982e9830f21b078a81e77aae48ec0f68ca996`, **10/10 pull-request
  workflows SUCCESS**, squash-merged as
  `703e39bd68eba2b05a08334685821798ff8f8017`. All six function-based
  CodeBrowser RPCs now share one production resolver that requires exact
  `Program` object identity between the current Program and its
  `ProgramLocation` before resolving a Function. This closes the previous
  inconsistency in `function.snapshot` and `decompiler.start` and prevents
  a stale location from another open Program being reinterpreted at the same
  numeric address. Real Ghidra 12.1.4 two-Program regression passed inside
  the CodeBrowser workflow; full integration, review-copy/source-pairs and
  ReAct Program-switch workflows also passed.

- [PR #498](https://github.com/bogkom/GhidrAssist/pull/498), exact HEAD
  `dc86e06bec02b1b7c3ad279b6500bb8c76a4b4ef`, **10/10 pull-request
  workflows SUCCESS**, squash-merged as
  `96cde387735769093170e7d20e9bf757c762f908`. Automation v3 now requires
  user-controlled textual selectors to be actual bounded JSON strings instead
  of accepting Gson number/Boolean coercion through `getAsString()`.
  Addresses, function/page identities, project paths, UI/profile/report
  selectors and protected Review/Apply token/name fields have explicit
  transport bounds before their existing semantic/authorization checks.
  The real Bearer-authenticated CodeBrowser regression rejects 70 non-string
  selector cases, representative over-limit selectors and an oversized RPC
  method name; full Java25/Ghidra 12.1.4 integration, review-copy/source-pairs
  and ReAct/Program-switch workflows passed on the same HEAD.

- [PR #500](https://github.com/bogkom/GhidrAssist/pull/500), exact HEAD
  `5ee1b764aee566780ed04ffe57cc28c65e5cc045`, **10/10 pull-request
  workflows SUCCESS**, squash-merged as
  `3fb3e55585f19ee4a8b52912e26419a3ff1e5ecc`. Automation HTTP requests
  now fail closed on malformed UTF-8 bytes before Gson parsing and every
  bounded textual selector rejects isolated UTF-16 surrogates while preserving
  valid supplementary code points. Real Bearer-authenticated CodeBrowser tests
  reject a lone-surrogate Listing selector, a lone-surrogate RPC method and a
  raw invalid UTF-8 byte sequence. One first-attempt Agentic bridge build was
  externally blocked by Maven Central HTTP 429; a single failed-job rerun on
  the **same exact HEAD** completed SUCCESS, while the other nine workflows
  also completed SUCCESS.

- [PR #502](https://github.com/bogkom/GhidrAssist/pull/502), exact HEAD
  `378e5b78c29fc3e9deb5e210b705b34059a33863`, **10/10 pull-request
  workflows SUCCESS**, squash-merged as
  `e497dddb3fd71fbad44155d2901ae6fa1289adcb`. The opt-in Automation HTTP
  server now requires the canonical envelope already emitted by shipped
  clients: exact `POST /rpc` with no query, JSON media type (optionally
  `charset=utf-8`), exactly one Authorization/Content-Type header and an
  exact 64-character lowercase hexadecimal bearer receipt. Bearer comparison
  uses `MessageDigest.isEqual`; responses add `no-store` and `nosniff`.
  Real Ghidra 12.1.4 CodeBrowser/Bearer regression accepted the canonical
  charset-qualified request and rejected both `/rpc?alias=1` and
  `text/plain`; launcher/session, review-copy, ReAct/CLI and the full
  Java25 integration build passed on the same HEAD.

- [PR #504](https://github.com/bogkom/GhidrAssist/pull/504), exact HEAD
  `c8cac882fac7a0cb1a6c622cd9cd11f36a09899e`, **10/10 pull-request
  workflows SUCCESS**, squash-merged as
  `3ddf8dc6ef70541fdd44c5a46722be0e1930fa43`. Automation request JSON is
  structurally preflighted before dispatch: duplicate decoded keys, excessive
  nesting, oversized numeric tokens, non-object roots/params and trailing JSON
  are rejected instead of relying on permissive Gson tree semantics.
- [PR #505](https://github.com/bogkom/GhidrAssist/pull/505), exact HEAD
  `6393310a55b6870198499a1bfc27524bd582a5c5`, **9/9 pull-request
  workflows SUCCESS**, squash-merged as
  `496e26ecf8617544af62497396913aca09a02fb3`. The loopback Automation
  server now owns a bounded worker pool and queue with explicit lifecycle
  shutdown, preventing unbounded request-thread growth.
- [PR #506](https://github.com/bogkom/GhidrAssist/pull/506), exact HEAD
  `6ccee9325ab5d907e905573fc51a2c78ea3c1476`, **9/9 pull-request
  workflows SUCCESS**, squash-merged as
  `9901e41c730e39a68294cd2cd0129f5602b757d0`. Startup now rejects
  noncanonical explicit port text instead of silently falling back to an
  ephemeral port, and Bearer/header preflight is bounded before comparison.
- [PR #507](https://github.com/bogkom/GhidrAssist/pull/507), exact HEAD
  `85dbf286bb533524282932859f05f7de2e4336d2`, **10/10 pull-request
  workflows SUCCESS**, squash-merged as
  `75933983aedb7a8ce9d685d30295351cbf73ff08`. Every Automation API v3
  method now has a closed parameter-name schema, so misspelled or unexpected
  fields fail instead of being silently ignored.
- [PR #508](https://github.com/bogkom/GhidrAssist/pull/508), exact HEAD
  `7b823b2cad67ee1f716b0b4789ab53c22c23733d`, **8/8 pull-request
  workflows SUCCESS**, squash-merged as
  `1a85dfd3605ea30551193f61ee7e2f77013c3fb6`. The CLI treats the local
  Automation session receipt as a credential: it requires a regular file,
  refuses symlinks/special files, verifies pre/open inode identity and on
  POSIX requires current-user ownership with no group/other permission bits.
  The first full-build attempt was externally rate-limited by Maven Central
  HTTP 429; only that failed job was rerun on the same HEAD and then passed.
- [PR #510](https://github.com/bogkom/GhidrAssist/pull/510), exact HEAD
  `4f4bbee663407f4282da3890090d65116fd0b665`, **8/8 pull-request
  workflows SUCCESS**, squash-merged as
  `12562a83fc344ea7533b9d0914d989b1381abc75`. The shipped CLI now
  requires RPC `params` to originate from a real object/dict and refuses an
  encoded request above the server's 64 KiB body ceiling before opening the
  loopback connection; falsey lists/strings/booleans are no longer rewritten
  to an empty parameter object.
- [PR #511](https://github.com/bogkom/GhidrAssist/pull/511), exact HEAD
  `7923f912a043ec3d2107c54d6d9e21bb776ccc01`, **6/6 pull-request
  workflows SUCCESS**, squash-merged as
  `48075af6776693de33489bb562c815326bcfaf2b`. `analysis.bundle` now
  reports `complete=false` when its bounded MMIO scan is known-complete but
  the retained 100-row MMIO page still has `mmio_has_more=true`; source-scan
  completeness can no longer mask display-level evidence loss.

- [PR #513](https://github.com/bogkom/GhidrAssist/pull/513), exact HEAD
  `2bffa4e9d76250123a459a54a82e3a6565837925`, **8/8 pull-request
  workflows SUCCESS**, squash-merged as
  `7c7b266e7ec6ba03262fd306e18b9025d6382943`. All six durable CLI
  evidence publishers (source-pairs, report, report-set, Agentic evidence,
  Review draft and iteration history) now share one private
  create-no-overwrite path: real non-symlink parent, flushed/fsynced temporary
  file, POSIX 0600, hard-link publication and cleanup. Existing files or
  symlink destinations are never replaced.
- [PR #516](https://github.com/bogkom/GhidrAssist/pull/516), exact HEAD
  `6ca1eb9834a044b28a560939e2a1e3e4781f87e6`, **8/8 pull-request
  workflows SUCCESS**, squash-merged as
  `66f49e5d73a5c6765672b05c665e08da11cfe845`. The matching offline
  readers use a single bounded regular-file open with no-follow/open-inode
  identity checks; symlinks, directories and FIFOs are rejected before read.
  Ordinary evidence may remain non-secret, while the bearer session keeps the
  stricter current-user/private-permission gate. The first review-copy build
  attempt was externally blocked by Maven Central HTTP 429; only the failed
  workflow was rerun on the same HEAD and then passed.
- [PR #517](https://github.com/bogkom/GhidrAssist/pull/517), exact HEAD
  `a6b1f10f93fcfffa9873abe7d76a8f7f50a3c3a9`, **2/2 pull-request
  workflows SUCCESS**, squash-merged as
  `61ee6130fe1b8ce7c9ba848e9da4ccfa1fcd4879`. Launcher reads of bearer
  session/readiness receipts now reject symlinks, broken symlinks, directories
  and FIFOs before read; an existing session receipt must be current-user
  private. Launcher state/diagnostic directories are likewise created or used
  only as real non-symlink directories before chmod, preventing a symlinked
  state path from redirecting credentials or permission changes.
- [PR #518](https://github.com/bogkom/GhidrAssist/pull/518), exact HEAD
  `b4635895f3320c2c1a50c3f4a03102ce129e1d50`, **23/23 pull-request
  workflows SUCCESS**, squash-merged as
  `2579ad01abd73ae807ad4fd0fbc98f7e175fe4bd`. The legacy synthetic-only
  Apply/Undo pilot no longer treats a writable file named
  `synthetic-mmio.bin` as sufficient authority. AUTO_SAFE synthetic
  prepare/commit/Undo and synthetic Agentic sidecar creation revalidate the
  active Ghidra Project locator and exact `/synthetic-mmio.bin` DomainFile
  against launch/test receipts, and cannot coexist with review-copy.
  `session.status` separates requested pilot enablement from actual identity
  authorization. Real CodeBrowser, ReAct/CLI, Agentic bridge, review-copy and
  full Java25/Ghidra 12.1.4 integration all passed on the exact HEAD.

- [PR #520](https://github.com/bogkom/GhidrAssist/pull/520), exact HEAD
  `df678076017e311c1fb92b1802a0dba84a680e55`, **9/9 pull-request
  workflows SUCCESS**, squash-merged as
  `30f061225aa0447eb0334767773b39979a19d09e`. The Java Automation
  server and shipped Python client now share explicit 65536-byte request and
  1048576-byte response ceilings. Oversized serialized success/error replies
  are refused server-side rather than producing a response the official
  client cannot consume.
- [PR #521](https://github.com/bogkom/GhidrAssist/pull/521), exact HEAD
  `11aeb41b2b0c060e2044e6e6128e0eb27c0e49da`, **8/8 pull-request
  workflows SUCCESS**, squash-merged as
  `f5b542b8d6cf8e3d6da04994c013762e52f220f2`. POSIX publication of all
  private offline checkpoints and the launcher Bearer session receipt is now
  anchored to one verified `O_DIRECTORY|O_NOFOLLOW` directory descriptor.
  Temporary create, exclusive hard-link publication and rollback no longer
  re-resolve a potentially replaced parent path; deterministic regressions
  swap the directory during publication and require no receipt in either
  location.
- [PR #522](https://github.com/bogkom/GhidrAssist/pull/522), exact HEAD
  `b49caeafa26abab02fa716df884b3be18b0fd2a7`, **2/2 pull-request
  workflows SUCCESS**, squash-merged as
  `07ca33fe0782470efb01cfe5090b295ba4f306d3`. Every launcher mode,
  including launches without `--program`, now authenticates the filesystem
  readiness receipt through a fresh Bearer `session.status` RPC and requires
  `schema=3,status=READY` before publishing a private session. Supplying a
  Program retains the stronger active+writable Program check.
- [PR #523](https://github.com/bogkom/GhidrAssist/pull/523), exact HEAD
  `a8ae7d013ad415c43d183ff2e8809daab83b9892`, **9/9 pull-request
  workflows SUCCESS**, squash-merged as
  `cc9a4684334826817d54465ab6661f4e9cdecfb7`. The authenticated
  `session.status` now returns the current JVM `server_pid`; the launcher
  requires it to equal the PID in the readiness receipt before promoting that
  receipt to a Bearer session. Missing, string-valued or cross-process PIDs
  fail closed. The first GA-09 extension-build attempt was externally blocked
  by Maven Central HTTP 429; only that failed workflow was rerun on the same
  exact HEAD, after which the complete 9/9 set passed including real
  CodeBrowser/Xvfb and review-copy paths.

- [PR #525](https://github.com/bogkom/GhidrAssist/pull/525), exact HEAD
  `a72c45981cbc3e1e2a3243cd6f5374b09307f772`, **9/9 pull-request
  workflows SUCCESS**, squash-merged as
  `11a82f4ca8c1080e02fdd529d11ccb0111e4c6bb`. The Java Automation
  server now writes and fsyncs a private temporary readiness receipt before
  create-no-overwrite hard-link publication, so launcher polling never treats
  a partially written final pathname as a complete candidate. The launcher
  permits only a newly appearing transiently incomplete candidate during the
  bounded startup poll; a malformed receipt that existed before launch still
  fails closed.
- [PR #526](https://github.com/bogkom/GhidrAssist/pull/526), exact HEAD
  `6c81180045726fb88478a9e41c3fd7492a2ba32e`, **2/2 pull-request
  workflows SUCCESS**, squash-merged as
  `e7e478b4c1c9107b1e60907ff6ef0ada56843a0d`. The launcher's non-POSIX
  bearer-session publication fallback now also writes/fsyncs a private
  same-directory temporary file and exposes the final pathname only by an
  exclusive hard link. The deterministic regression exercises that portable
  helper directly and verifies complete-before-link, cleanup and
  create-no-overwrite behavior; real review-copy Ghidra 12.1.4 also passed.
- [PR #527](https://github.com/bogkom/GhidrAssist/pull/527), exact HEAD
  `35090fc3e4f127f0d9f5389327cc589a60f847a5`, **41/41 pull-request
  workflows SUCCESS**, squash-merged as
  `a137d73d235e5b85c7f125f166c79eae04d93e26`. Full Evidence previously
  accepted both SIMCR and SYNCR literal word writes but always invoked the
  sourced bitfield decoder as `SIMCR`; a real SYNCR site could therefore be
  rendered with SIMCR fields. The renderer now passes the actual site register.
  The genuine Ghidra 12.1.4 CodeBrowser fixture isolates the real
  `MOVE.W #$D084,$FFFA04` source line and requires SYNCR W/X/Y/EDIV fields
  while explicitly refusing SIMCR MM/IARB leakage. This remains static source
  evidence and does not assert an active clock configuration.
- [PR #529](https://github.com/bogkom/GhidrAssist/pull/529), exact HEAD
  `3869d05b54fc2c037b54cb7779b70f6dd23975a7`, **10/10 pull-request
  workflows SUCCESS**, squash-merged as
  `38cd1da0a33034d94ece491194aa8d0dbab1adbc`. The Automation server now
  validates an optional single `Content-Length` before reading the request
  body. A declared body above the 65536-byte RPC ceiling, malformed decimal
  length or duplicate length header fails before body read; chunked/unknown
  length remains protected by the independent bounded read. A real Ghidra
  12.1.4 CodeBrowser raw-socket probe declares 65537 bytes, sends no body and
  requires HTTP 400 without consuming a bounded worker waiting for payload.
- [PR #530](https://github.com/bogkom/GhidrAssist/pull/530), exact HEAD
  `cd7b21cff003cc760b7a7a56c8d9290630fbee63`, **30/30 pull-request
  workflows SUCCESS**, squash-merged as
  `d337ceb83b7e54c87846f4db74981d31bb489c7a`. The selected MC68332
  profile now models SYPCR's reviewed whole-register programming rule as
  `WRITE_ONCE_AFTER_RESET` instead of `UNKNOWN`, while retaining all six
  D-10/PDF224 field-level write-once flags. Profile/decoder/pinned witness,
  official publisher-PDF and full Ghidra 12.1.4 gates passed. This metadata
  does not assert that a first write was reached or accepted, nor watchdog
  runtime operation.
- [PR #531](https://github.com/bogkom/GhidrAssist/pull/531), exact HEAD
  `f4fdff86c0bda704bd32ad520ba5a4e988d101e7`, **2/2 pull-request
  workflows SUCCESS**, squash-merged as
  `7f78bcede3d7e7ab9e9c0f68128c00fd4acddd98`. Launcher publication and
  stale-receipt inspection now share one complete private-session validator
  covering schema, port, PID, lowercase 256-bit bearer and test/trusted mode.
  Malformed credentials are not auto-deleted merely because their PID is
  absent; live/uninspectable PIDs remain fail-closed. The launcher's local
  receipt/server-reply parser also rejects structural nesting beyond 64 levels,
  matching the CLI, so deeply nested new readiness candidates stay inside the
  bounded polling failure path instead of escaping as recursion failures.
  Real review-copy prepare/apply/undo and source-pair/checkpoint regressions
  passed on the exact HEAD.

- [PR #534](https://github.com/bogkom/GhidrAssist/pull/534), exact HEAD
  `b8d914ef9a894140140c7e9dca1a459b5de7d9a0`, **9/9 pull-request
  workflows SUCCESS**, squash-merged as
  `1e2b1cfe4b536a37434afc6216612e426b24c4db`. Local Agentic
  review/checkpoint/program-binding JSON is now decoded as strict UTF-8 and
  structurally bounded to 64 object/array levels before Gson tree
  construction. Malformed bytes or pathological nesting fail closed instead
  of being normalized into a different local artifact.
- [PR #535](https://github.com/bogkom/GhidrAssist/pull/535), exact HEAD
  `6cfee6d15772a90586b1a5ff235e416b3c5e7137`, **12/12 pull-request
  workflows SUCCESS**, squash-merged as
  `75718a9e1d46c8442c7f6d80ac4c7ddcca06ccce`. Automation RPC and
  local Agentic imports now share one streaming strict-JSON preflight:
  duplicate decoded keys, trailing JSON, malformed UTF-16 strings,
  over-deep structure and oversized numeric tokens are rejected before Gson
  tree construction. One first-attempt GA-12 build was externally blocked by
  Maven Central HTTP 429 before product compilation; only that failed job was
  rerun on the **same exact HEAD**, after which the complete 12/12 set passed.
- [PR #536](https://github.com/bogkom/GhidrAssist/pull/536), exact HEAD
  `755d56262e88aadbe5dd48fb7791a2df898fb020`, **44/44 pull-request
  workflows SUCCESS**, squash-merged as
  `340e0023c4fc11f20321cbc7a498741eff21203b`. The already sourced
  MC68332 SYPCR profile is now visible in focused read-only Analyze/Overview/
  Full Evidence/RAG. Direct literal extraction is register-width-aware, so
  exact full-register `MOVE.B #imm,$YFFA21` retains an 8-bit SYPCR value
  while partial, indirect and derived writes remain UNKNOWN. Byte-wide SYPCR
  is explicitly excluded from the separate 16-bit MM/CS word consensus. A
  genuine Ghidra 12.1.4 CodeBrowser fixture verifies
  `MOVE.B #$AC,($00FFFA21).L`, sourced SWE/SWP/SWT/HME/BME/BMT fields and
  the write-once / first-accepted-write-not-proven caveat, with no SIMCR
  MM/IARB leakage. This remains static source evidence and does not prove
  watchdog execution or that the first SYPCR write was accepted.

- [PR #538](https://github.com/bogkom/GhidrAssist/pull/538), exact HEAD
  `5c29997eea7fb8a76023bfe5aaa32ab2455340e7`, **44/44 pull-request
  workflows SUCCESS**, squash-merged as
  `c3906bb6fd5c92e907080a9e3ab6ad78cb2c1baf`. The already sourced
  MC68332 PICR/PITR definitions are now visible in focused read-only
  Analyze/Overview/Full Evidence/RAG. Exact direct full-register `MOVE.W`
  literals retain PIRQL/PIV and PTP/PITM candidates while partial, indirect
  and derived writes remain UNKNOWN. The genuine Ghidra 12.1.4 CodeBrowser
  fixture verifies disconnected `MOVE.W #$07FF,($00FFFA22).L` and
  `MOVE.W #$01A5,($00FFFA24).L` sources and requires the explicit
  no-active-interrupt/vector/ISR/timer/period caveat with no SIMCR MM/IARB
  leakage. RSR remains outside initialization scope because it is read-only
  reset-status evidence.

- [PR #540](https://github.com/bogkom/GhidrAssist/pull/540), exact HEAD
  `97cc51e51b562392a37e07fc2b8322d5d6315db6`, **44/44 pull-request
  workflows SUCCESS**, squash-merged as
  `4b3852a7f3f1f583865d66fea077f44cee5888aa`. The already reviewed
  MC68332 Port E/F definitions are now visible in focused read-only
  Analyze/Overview/Full Evidence/RAG for exact direct full-byte immediate
  writes to `PORTE0/1`, `DDRE`, `PEPAR`, `PORTF0/1`, `DDRF` and
  `PFPAR`. The genuine Ghidra 12.1.4 CodeBrowser fixture contains eight
  isolated `MOVE.B` sources and verifies register-specific sourced fields,
  focused RAG isolation and explicit no-physical-pin/direction/bus-control/
  IRQ/MODCLK-state caveats. Byte-wide Port E/F evidence remains outside the
  separate 16-bit MM/CS consensus and does not widen Review/Apply authority.
  Three first-attempt real-Ghidra jobs were externally blocked during
  dependency resolution by Maven Central HTTP 429 before their tests ran;
  only those failed jobs were rerun on the **same exact HEAD**, and all three
  then completed the full Ghidra integration successfully. The final exact
  HEAD set is 44/44 SUCCESS.

- [PR #542](https://github.com/bogkom/GhidrAssist/pull/542), exact HEAD
  `a6feb2f391e978e71e1c2b723a5d73a16527ad30`, **44/44 pull-request
  workflows SUCCESS**, squash-merged as
  `4ceca768b6fa0157566ef9045b8f13e1339083aa`. MC68332 RSR now has a
  separate read-only source-reference presentation instead of being promoted
  into initialization evidence. A genuine Ghidra 12.1.4 CodeBrowser fixture
  verifies `MOVE.B ($00FFFA07).L,D0` as a static RSR address reference while
  the runtime byte and actual reset cause remain UNKNOWN; no
  EXT/POW/SW/HLT/LOC/SYS/TST values are inferred. RSR stays outside sourced
  literal decoding, initialization/write counts, MM/CS consensus and GA-14
  configuration comparison. One first-attempt GA-11 build was externally
  blocked by Maven Central HTTP 429 before its test ran; only that failed job
  was rerun on the **same exact HEAD**, after which the full real-Ghidra VBR
  regression passed. No Review/Apply authority was added.

- [PR #544](https://github.com/bogkom/GhidrAssist/pull/544), exact HEAD
  `fb068e4f2a6699f635337c2a9a01e92234b6cede`, **26/26 pull-request
  workflows SUCCESS**, squash-merged as
  `e043b3775d64d6727bffb4a69f39ba9bc382a3d8`. MC68332 SWSR service
  semantics are pinned independently to the authenticated publisher manual:
  printed page 4-6 / physical PDF 46 requires ordered writes `$55` then
  `$AA`, while D-11 / physical PDF 225 identifies SWSR at `$YFFA27`
  and states reads return `$00`. The witness is source-only and does not
  authenticate arbitrary caller text or prove watchdog execution.
- [PR #546](https://github.com/bogkom/GhidrAssist/pull/546), exact HEAD
  `de28861c39baae0f23d9e07b20638cf14a5e0177`, **44/44 pull-request
  workflows SUCCESS**, squash-merged as
  `f2a23eb370b7671f485eee68c988a3d271bffeb7`. Hardware Analyze/RAG now
  publishes SWSR as a separate watchdog-service source category rather than
  initialization/configuration state. A `55-AA SOURCE-ORDER CANDIDATE`
  requires adjacent SWSR writes in source-PC order within the same recognized
  Ghidra function, exact byte literals `$55` then `$AA`, and the same
  candidate SWSR address; an intervening SWSR write, reversed order, separate
  or unknown function ownership, cross-MM-window addresses or unknown literal
  refuses the pair. Generic CPU32 survey mode retains source bytes but applies
  **no MC68332 55-AA service semantics**. SWSR is excluded from sourced
  bitfield decoding, initialization counts, function-role inference and the
  Listing/CFG startup-configuration merge. The genuine Ghidra 12.1.4
  CodeBrowser fixture retains four SWSR writes (one `55 -> NOP -> AA`
  function and one independent reversed `AA -> NOP -> 55`) and requires
  exactly one static candidate plus focused RAG isolation. Even that candidate
  does not prove execution, feasible control flow, SWE=1, completion before
  timeout, successful service, reset avoidance or hardware readback.

- [PR #548](https://github.com/bogkom/GhidrAssist/pull/548), exact HEAD
  `1958126e4b57c410da75da884a38ebdcd3207c84`, **8/8 pull-request
  workflows SUCCESS**, squash-merged as
  `c420def8f8d3cd7e6b508e1d4590162bc98d8ee7`. Hash-verified offline
  source-pair and Agentic findings checkpoints now use closed, explicit schema
  variants instead of accepting arbitrary rehashed extra fields. Source-pair
  payloads retain only the documented legacy/current forms and rows accept
  exactly the historical six-field shape or the current eight/nine-field
  shape where Gson may omit nullable `candidateVbrBase`; current RESET/VBR
  fields are type/range checked. Agentic payloads retain explicit
  legacy/current root/lineage forms, canonical notices (plus one exact
  historical lineage notice), exact five-field finding rows, production
  relevance 0..10, Java-long timestamps and UTF-16 text bounds. The same row
  validator runs during live capture and offline verify. Rehashed
  `apply_authorized`, `resumable_ai_session`, arbitrary row metadata or
  forged safety notices are rejected even with a correctly recomputed SHA-256.
  Existing legacy checkpoints remain explicitly test-covered. Real
  CodeBrowser source-pair JSON-RPC/CLI snapshot, post-restart ReAct lineage,
  review-copy and the full Ghidra 12.1.4 integration all passed. The first
  GA-09 attempt was blocked before product tests because the runner APT mirror
  temporarily lacked X11 packages; rerunning only that failed workflow on the
  **same exact HEAD** completed SUCCESS. SHA-256 remains an integrity check,
  not actor authentication, AI-session resume or Review/Apply authority.

- [PR #550](https://github.com/bogkom/GhidrAssist/pull/550), exact HEAD
  `a9480015b1c3a138fec9274fcd7e756d3b091b17`, **8/8 pull-request
  workflows SUCCESS**, squash-merged as
  `2045e9064aff56db1c3711c28dbb1613406458ef`. Single-format hardware
  report checkpoints and atomic three-format report-set checkpoints now
  require the exact canonical safety notice emitted by their capture path.
  They already had closed envelope/payload/metadata schemas, exact content
  size/hash checks and explicit `apply_authorized=false`, but prefix-only
  notice checks allowed a locally modified file to append misleading
  authorization text, recompute SHA-256 and still pass format verification.
  Adversarial regressions now rewrite each notice to claim Review/Apply
  authority, recompute the correct payload SHA-256, and require refusal.
  Real report/report-set CLI, ReAct, review-copy, CodeBrowser and full Ghidra
  12.1.4 integration all passed on the exact HEAD. SHA-256 remains an
  integrity check, not an actor signature or authorization grant.

- [PR #552](https://github.com/bogkom/GhidrAssist/pull/552), exact HEAD
  `3c7271fc876d835ee96319490aea903ba6fe46b3`, **43/43 pull-request
  workflows SUCCESS**, squash-merged as
  `77c31ab5fffe5e78622b48fb9319c3d40e0b68ea`. The already
  publisher-verified MC68332 TPU Table D-5/D-6 geometry is now exposed to
  Hardware Analyze/RAG only as explicit-device **geometry/reference
  evidence**. A fail-closed product view requires exactly 20 control
  registers and 100 conventional parameter words with reviewed offsets,
  16-bit widths, D-30/PDF244 or D-37/PDF251 folios, D-5 control access
  classes, UNKNOWN parameter access, no bitfields, no reset value and UNKNOWN
  write policy. Generic CPU32 publishes no MC68332 TPU geometry. Genuine
  Ghidra 12.1.4 fixtures cover TPUMCR at the first control offset and
  `TPU_CH15_P7` at the final conventional parameter word; Full Evidence and
  focused RAG retain source PC/address/width/access/page while explicitly
  keeping register value, parameter content, channel behavior and runtime TPU
  state UNKNOWN. The independent `HardwareTpuTableWitness` plus SHA-pinned
  publisher-PDF CI remains the source-authentication boundary. One GA-18
  package-A workflow was initially blocked before product compile/run by
  Maven Central HTTP 429 on all three bounded dependency attempts; only that
  failed workflow was rerun on the **same exact HEAD**, then the full 43/43
  set completed SUCCESS.

- [PR #554](https://github.com/bogkom/GhidrAssist/pull/554), exact HEAD
  `e66403c0ae50edd37a9af3b8b24ecf2625c1eb66`, **43/43 pull-request
  workflows SUCCESS**, squash-merged as
  `4bdbb012604cfc4563d72035eaee5f5ac95d3c8d`. The already
  publisher-verified MC68332 QSM Table D-4 geometry is now exposed to
  Hardware Analyze/RAG only as explicit-device **geometry/reference
  evidence**. A fail-closed product view requires exactly 64 canonical QSM
  rows: sixteen control/SCI/QSPI registers plus sixteen 16-bit RR words,
  sixteen 16-bit TR words and sixteen 8-bit CR bytes, all with reviewed
  offsets, widths, access classes and D-18/PDF232 source folio. Generic CPU32
  publishes no MC68332 QSM geometry. Genuine Ghidra 12.1.4 fixtures cover
  QSMCR, SPCR0 and final CR15; Full Evidence and focused RAG retain only
  source PC/address/width/access/page and explicitly keep register value,
  queue content, SCI/QSPI behavior and live QSM state UNKNOWN. The independent
  `HardwarePeripheralTableWitness` plus SHA-pinned publisher-PDF CI remains
  the source-authentication boundary. Three unrelated real-Ghidra workflows
  initially failed before product compilation because Maven Central returned
  HTTP 429; only those failed workflows were rerun on the **same exact HEAD**,
  after which the complete 43/43 set passed.

**Scope/limits:** the hardening changes recorded in this checkpoint are
transfer/completeness/source-isolation/input-contract, local-file/transport,
launcher process-identity, synthetic-test capability, strict local/RPC JSON
handling and sourced-report correctness hardening. They do not
prove instruction execution, active SIMCR/MM, VBR/ISR state, physical CS
mapping or private ECU411 behavior; they do not enable new production writes
or reactivate Wyse/Precision/Supervisor execution. Existing formal GA-01–GA-18
acceptance remains the controlling criterion set.


## GA-14 — formalny odbiór source-safe firmware configuration comparison DONE (2026-12-08)

**GA-14: DONE według kryterium roadmapy „Assess Ghidra Version Tracking first; later CS/VBR/peripheral diff”.** Pakiet funkcjonalny [PR #471](https://github.com/bogkom/GhidrAssist/pull/471) ustanowił niezależny, bounded, read-only schemat porównania dwóch jawnie wybranych MC68332 Analyze results i decyzję, że Ghidra Version Tracking może służyć wyłącznie jako opcjonalna korelacja kodu, nie jako źródło prawdy o konfiguracji sprzętu. Pakiet domykający [PR #472](https://github.com/bogkom/GhidrAssist/pull/472) został squash-merged jako `d035a74f9ae2062e813d84737b59507c84092544` z exact HEAD `1f967d129839d02660ef2bcf88537d9cb8c44068`; **71/71 pull-request workflow runs SUCCESS**, bez nierozwiązanych wątków review.

Exact-head acceptance evidence:
- `GA-14 source-safe firmware configuration diff` run `48097149803` SUCCESS — bounded pure-Java diff, complete/incomplete evidence rules, exact vs ambiguous source changes, explicit original-import SHA semantics i brak write authority.
- `GA-14 real two-Program Ghidra configuration diff` run `48097149041` SUCCESS — dwie odrębne syntetyczne CPU32/MC68332 Programs w izolowanej Ghidrze 12.1.4, production `HardwareInventoryService.scan(..., true, ...)`, niezależne SIMCR/CSBAR/VBR evidence, detached snapshots i porównanie bez modyfikacji Program DB.
- `Hardware Analysis extension integration build` run `48097149280` SUCCESS — pełny Java25/Ghidra 12.1.4 PUBLIC build na tym samym HEAD.
- Pozostałe **68** wywołanych workflow na exact HEAD również SUCCESS, w tym istniejące RESET/MMIO/VBR/CS/Review/Apply/Undo/cache/GUI regresje; brak regresji w zaakceptowanych GA-01–GA-13/15–GA-18.

Source-scoped CS acceptance:
- function-local CSBAR/CSOR/CSPAR contexts są zbierane jako strukturalne bounded evidence przed limitami prezentacji Markdown;
- każdy context zachowuje jeden function/source PC/SIM MM0 lub MM1 i nie jest łączony z inną funkcją, gałęzią ani mapą MM;
- exact CS-window delta wymaga pojedynczego kompletnego, niepewnościowo czystego contextu po obu stronach; alternatywy, omissions, unknown aliases i konflikty pozostają AMBIGUOUS/UNKNOWN;
- porównanie dekoduje kandydackie okna istniejącym `ChipSelectModel`, ale nie promuje ich do aktywnej mapy magistrali.

**Granice DONE:** GA-14 porównuje statyczne, source-bound kandydaty konfiguracji dwóch firmware. Nie dowodzi wykonania instrukcji, pierwszego skutecznego SIMCR/MM write, aktywnego VBR/ISR, fizycznych CS windows/urządzeń, poprawności dowolnego VT association ani zgodności edytowanych Program DB wyłącznie z powodu równego import SHA. GA-14 nie dodaje prawa Review/Apply ani automatycznego Auto Version Tracking.

## GA-18 — formalny odbiór Automation API v3 + exact-head CI DONE (2026-12-08)

**GA-18: DONE według bieżącej decyzji projektowej: Automation API v3 + izolowane GitHub Actions, bez reaktywacji historycznych workerów/timerów Wyse/Precision/Supervisora.** Formalny pakiet [PR #469](https://github.com/bogkom/GhidrAssist/pull/469) został squash-merged jako `182dad7e4a18a1d787b105a7ce8a2bcfa440bfb4` z exact HEAD `433298b80c7ef083a69004710ba94048ed3a3df8`; **7/7 wymaganych GitHub Actions workflow runs SUCCESS**, bez nierozwiązanych wątków review.

Exact-head acceptance set:
- `GA-18 local agent launcher contract` run `48088556090` SUCCESS — schema-v3 launcher/session contract, bounded canonical JSON i transport policy.
- `GA-18 isolated review-copy Automation API regression` run `48088555953` SUCCESS — rzeczywisty izolowany CodeBrowser: Review prepare → Apply → native Undo, source-pair JSON-RPC/CLI, stale-cursor/offline-tamper guards oraz odmowa złego source SHA przed zapisem.
- `GA-15 bounded agent findings and context regressions` run `48088555969` SUCCESS — jawne limity tool/findings/evidence i loss receipts.
- `GA-12/15 real ReAct evidence pages and explicit local checkpoint` run `48088555973` SUCCESS — source/run/revision-bound evidence i lokalny checkpoint bez dziedziczenia authority.
- `GA-15/18 running ReAct cancel, Program switch and late callback E2E` run `48088556255` SUCCESS — exact-run cancel, Program switch i late-callback refusal.
- `GA-15/18 real ReAct Ghidra tool through JSON-RPC and CLI` run `48088556386` SUCCESS — istniejące natywne read-only narzędzie Ghidry przez ReAct → lokalny Bearer JSON-RPC → osobny CLI → offline checkpoint/history.
- `Hardware Analysis extension integration build` run `48088556032` SUCCESS — pełny Java25/Ghidra 12.1.4 PUBLIC build i izolowane regresje.

**Granice DONE:** Bearer authentication nie daje automatycznie prawa zapisu; produkcyjne write pozostaje wyłączone. Jedyny zaakceptowany automated write path to jawnie opt-in, izolowany review-copy AUTO_SAFE z ponowną kontrolą project path, Program path i executable SHA-256. DONE nie reaktywuje Supervisora/Wyse/Precision, nie dowodzi wykonania prywatnego ECU411 firmware ani stanu MCU, nie uwierzytelnia człowieka/AI i nie jest manualnym GUI/Supervisor PASS.

## GA-15 — formalny odbiór bounded Agentic evidence + policy DONE (2026-12-08)

**GA-15: DONE według jawnego kryterium roadmapy „Don't duplicate existing tools; budget/policy evidence regression”.** Formalny pakiet [PR #467](https://github.com/bogkom/GhidrAssist/pull/467) został squash-merged jako `796649db386c50c8d8a0aeabae67f691b10e3ff3` z exact HEAD `cd2bb9b1f4d09a7330413714e3c4216bcde07bfe`; **7/7 wymaganych GitHub Actions workflow runs SUCCESS**, bez nierozwiązanych wątków review.

Exact-head acceptance set:
- `GA-15 bounded agent findings and context regressions` run `48087526804` SUCCESS — bounded findings/tool text/UTF-16, relevance budget i jawne loss receipts.
- `GA-12/15 complete checkpoints and versioned Agentic findings pages` run `48087526841` SUCCESS — revision-pinned pages, stale stitching refusal i kompletność źródła oddzielona od kompletności strony.
- `GA-12/15 real ReAct evidence pages and explicit local checkpoint` run `48087527295` SUCCESS — run/Program/import/source identity, terminal completion policy oraz bounded local checkpoint/CLI contracts.
- `GA-12/15 real Ghidra Program Agentic read-only evidence bridge` run `48087527188` SUCCESS — rzeczywisty izolowany Program Ghidry 12.1.4, niezmieniona revision i jawna source incompleteness bez model calls.
- `GA-15/18 running ReAct cancel, Program switch and late callback E2E` run `48087526805` SUCCESS — rzeczywisty CodeBrowser/ReAct, exact-run cancellation, Program switch oraz odmowa late callback resurrection.
- `GA-15/18 real ReAct Ghidra tool through JSON-RPC and CLI` run `48087527245` SUCCESS — istniejące natywne read-only narzędzie Ghidry przez ReAct → Bearer Automation JSON-RPC → osobny CLI, fresh policy/budget, stale-run refusal, offline evidence/history bez dziedziczenia tool/Apply authority.
- `Hardware Analysis extension integration build` run `48087527118` SUCCESS — pełny Java25/Ghidra 12.1.4 PUBLIC build oraz szeroki izolowany zestaw regresji.

**Granice DONE:** GA-15 nie tworzy drugiego zestawu semantyki narzędzi ani automatycznego Apply. Offline checkpoint/history nie odtwarza ukrytego/model state, nie dziedziczy approval/tool policy i nie uwierzytelnia człowieka/AI. Odbiór jest dowodem bounded/source-honest Agentic orchestration na syntetycznej/izolowanej Ghidrze, nie wykonania prywatnego firmware ECU411, poprawności dowolnego zewnętrznego modelu, manualnego GUI ani Supervisor PASS.

## GA-08 / GA-13 — formalny odbiór safe naming + provenance DONE (2026-12-08)

**GA-08 i GA-13: DONE wyłącznie według jawnych kryteriów roadmapy.** Formalny pakiet [PR #465](https://github.com/bogkom/GhidrAssist/pull/465) został squash-merged jako `9f608a234f662294b00e6b78a064f5f9592da282` z exact HEAD `e87bea52140af88c1dcdde6beddc5d972127eef6`; **10/10 wymaganych GitHub Actions workflow runs SUCCESS**, bez nierozwiązanych wątków review.

**GA-08 — „Collision-safe preview, preserve user labels/types/storage, stale/conflict refusal, explicit consent, native Undo/Redo; A-register activity does not identify a decompiler HighVariable”:**
- `GA-08/13 legacy naming and pointer CSV safety` run `48083090649` SUCCESS — propozycje nazw pozostają review-only, konfliktujące/istniejące nazwy i słabe dowody nie stają się Apply-ready.
- `Hardware pointer role proposals` run `48083090663` SUCCESS — source-only aktywność A-register może sugerować rolę, ale nie identyfikuje automatycznie decompiler HighVariable, parametru ani local variable.
- `GA-05/08 review-only pointer variable identity and approval policy` run `48083090750` oraz `GA-05/08 real Ghidra pointer variables Review Apply Undo Redo` run `48083091008` SUCCESS — approval jest związany z dokładną Function DB variable identity, typem i storage; stale/conflict przypadki fail-closed, a Apply/Undo/Redo są zweryfikowane w rzeczywistej izolowanej Ghidrze 12.1.4.

**GA-13 — „Check actual Ghidra 12.1.4 SourceType API; retain rationale and Undo”:**
- `Hardware review provenance regression` run `48083090583` SUCCESS — audit korzysta z rzeczywistego Ghidra SourceType i nie traktuje USER_DEFINED/ANALYSIS/IMPORTED jako uwierzytelnionego autora.
- `GA-13 transactional function rename receipt integrity` run `48083090584`, `GA-13 saved function rename receipt read-only audit` run `48083090628` i `GA-13 fail-closed rename receipt codec` run `48083090697` SUCCESS — wersjonowane, bounded receipts zachowują reviewed revision/import metadata, before/after name, source-only rationale i write sites; corrupt/duplicate/stale/oversized dane są odrzucane.
- `GA-13 real Ghidra saved rename receipt across distinct JVMs` run `48083090710` SUCCESS — zapisany receipt i SourceType są ponownie odczytywane w drugim świeżym JVM bez mutacji.
- `Hardware Analysis extension integration build` run `48083090723` SUCCESS — pełny Java25/Ghidra 12.1.4 PUBLIC build przeszedł na tym samym HEAD.

**Granice DONE:** GA-08 nie zezwala na automatyczne nazywanie z samych statycznych ról A-register i nie rozszerza Apply authority poza jawnie zatwierdzone operacje. GA-13 zachowuje pochodzenie/rationale operacji GhidrAssist, ale nie uwierzytelnia człowieka/AI, nie tworzy kryptograficznie podpisanego autorstwa ani append-only historii wszystkich odrzuconych/wycofanych decyzji. Odbiór nie dowodzi wykonania firmware, stanu sprzętu, niezależnego manualnego GUI ani Supervisor PASS.

## GA-02 / GA-03 — formalny odbiór path-conditional + indirect MMIO DONE (2026-12-08)

**GA-02 i GA-03: DONE wyłącznie według jawnych kryteriów roadmapy.** Formalny pakiet [PR #464](https://github.com/bogkom/GhidrAssist/pull/464) został squash-merged jako `0e613b96c3bebc85f38963584fd1edc4ea33c940` z exact HEAD `a0d2828a2facf00f3adca35e24a5d62077be6f8d`; **11/11 GitHub Actions workflow runs SUCCESS**.

**GA-02 — „Branch/alias/call uncertainty preserved, addresses and source paths”:**
- `RESET candidate configuration alternatives` run `48080703693` SUCCESS — alternatywne/niekompletne startup paths pozostają kandydatami, unknown writes nie stają się wykonanym stanem.
- `Hardware CFG MMIO write provenance` run `48080703749` SUCCESS — aliasy, write widths, source addresses i SIMCR alternative paths zachowują provenance.
- `GA-02/03 one-hop direct CALL register-context source integrity` run `48080703843` oraz `GA-02/03 interprocedural CALL-site SIMCR candidate analysis` run `48080703504` SUCCESS — caller-local A/D context, branch convergence, missing/unknown targets i source paths są bounded i nie używają cross-call last-value-wins.
- `GA-02/03 real Ghidra branch-convergent register-return proof` run `48080703727` SUCCESS — rzeczywista izolowana Ghidra 12.1.4 potwierdziła production branch/return source semantics.

**GA-03 — „Synthetic alias joins, call barriers, no invented constants”:**
- `GA-02/03 CPU32 width-aware P-code MMIO constant semantics` run `48080704004` SUCCESS — CPU32 width/sign-extension i unsupported arithmetic nie mogą tworzyć cichego low24 constant.
- `GA-02/03/11 bounded computed CALL transitive MAY evidence` run `48080703722` oraz `GA-02/03/11 byte-verified computed JSR SIMCR MM MAY` run `48080703531` SUCCESS — indirect target pozostaje bounded MAY/UNKNOWN i nie staje się syntetycznym direct CALL/RESET/ISR edge.
- `GA-02/03 real CPU32 indexed STORE through two-hop CALL` run `48080703681` oraz `GA-02/03 real CPU32 adjacent indirect JSR source provenance` run `48080703680` SUCCESS — genuine synthetic CPU32 pokrywa indexed/alias/call-barrier przypadki na exact built extension.
- `Hardware Analysis extension integration build` run `48080703678` SUCCESS — pełny Java25/Ghidra 12.1.4 PUBLIC build i istniejące genuine CFG/CALL/indirect regressions przeszły na tym samym HEAD.

**Granice DONE:** odbiór potwierdza source-honest analizę statyczną. Nie dowodzi kolejności wykonania, pierwszego executed SIMCR write, latched MM, fizycznej mapy CS, rzeczywistych urządzeń zewnętrznych, branch feasibility ani active VBR/ISR. Nie daje Review/Apply authority i nie jest manualnym GUI/Supervisor PASS.

## GA-01 — formalny odbiór RESET vector/entry + bounded static flow DONE (2026-12-08)

**GA-01: DONE wyłącznie według jawnego kryterium roadmapy** „Validate vector bytes / entry, distinguish reachable/candidate/unknown”. Formalny pakiet [PR #463](https://github.com/bogkom/GhidrAssist/pull/463) został squash-merged jako `22775ecd669b0679d94221b07c545d932c91d2d0` z exact HEAD `8bfbcd1547ac58ceee214b7bdd50fcf9a28c9b3b`; **5/5 GitHub Actions workflow runs SUCCESS**.

- `Hardware RESET static flow tests` run `48079262258` SUCCESS — bounded direct-CALL RESET graph zachowuje recognized/reachable/unknown, cycles/missing targets i limity bez fałszywych negatywów.
- `GA-01/11 real Ghidra RESET interior entry refusal` run `48079262548` SUCCESS — rzeczywista izolowana Ghidra 12.1.4 odróżnia exact function entry od interior pointer; interior nie jest automatycznie promowany do RESET root.
- `GA-01/02/03/11 static vector/RESET correlation regressions` run `48079262368` SUCCESS — deterministyczny fixture CPU32 ma jawnie sprawdzane bajty/SHA, runtime decoder pochodzi z exact installed extension, a vector/RESET source evidence nie tworzy syntetycznej CALL edge ani execution proof.
- `Hardware exception vector candidates tests` run `48079262624` SUCCESS — pointer candidates pozostają exact/interior/unmapped/invalid/unknown zamiast dynamicznego ISR/VBR claim.
- `Hardware Analysis extension integration build` run `48079262357` SUCCESS — pełny Java25/Ghidra 12.1.4 PUBLIC build i istniejące genuine synthetic RESET/CALL/vector safety regressions przeszły na tym samym HEAD.

**Granice DONE:** „reachable” oznacza wyłącznie bounded static direct-CALL source reachability z rozpoznanego RESET entry. Odbiór nie dowodzi rzeczywistego przebiegu ECU411, branch feasibility, pierwszego/latched SIMCR/MM write, fizycznej mapy CS, active VBR/ISR/IRQ ani peryferiów. Nie daje Review/Apply authority i nie jest manualnym GUI/Supervisor PASS.

## GA-11 — formalny odbiór static vector/VBR/ISR candidates DONE (2026-12-08)

**GA-11: DONE wyłącznie według jawnego kryterium roadmapy** „Static candidates not treated as active IRQs”. Formalny pakiet [PR #462](https://github.com/bogkom/GhidrAssist/pull/462) został squash-merged jako `68ece8599df3ea7ff137c5ec1efafd2ad2de14c2` z exact HEAD `3f7fd7876cc3319f36b7be63bd03db3a674353c6`, na którym zakończyło się **9/9 GitHub Actions workflow runs SUCCESS**.

**Macierz przyjętych kryteriów GA-11:**
- `Hardware exception vector candidates tests` run `48078042847` SUCCESS — niezależny model rozróżnia exact-entry/interior/unmapped/invalid/unknown i jawnie odrzuca dynamiczne ISR/VBR claims.
- `GA-01/02/03/11 static vector/RESET correlation regressions` run `48078043271` SUCCESS — RESET membership, frontiers i source paths pozostają bounded static evidence; pointer wektora nie staje się direct CALL ani dowodem wykonania.
- `GA-11 bounded relocated VBR source-table evidence` run `48078043236` SUCCESS — MOVEC/VBR daje tylko source-scoped relocated-table candidate.
- `GA-02/03/11 exact vector-handler SIMCR MM source roots` run `48078042979` SUCCESS — handler MM/alias/UNKNOWN pozostaje MAY/UNKNOWN, bez aktywnego IRQ.
- `GA-01/02/03/11 RESET indirect SIMCR MM and MOVEC source correlation` run `48078043127` SUCCESS — retained indirect-JSR/MOVEC source identities nie tworzą syntetycznych IRQ/ISR ani direct CALL edges.
- `GA-06/11 MC68332 profile-bound VBR pointer evidence` run `48078042885` SUCCESS — model-specific VBR constraints wymagają jawnego MC68332; generic CPU32 ich nie dziedziczy.
- `GA-11 real Ghidra 12.1.4 headless synthetic vectors` run `48078042835` SUCCESS oraz `GA-11 real Ghidra MOVEC relocated VBR vector-table candidates` run `48078042759` SUCCESS — rzeczywiste izolowane syntetyczne Ghidra potwierdziły image-zero i relocated-VBR behavior na zbudowanym rozszerzeniu.
- `Hardware Analysis extension integration build` run `48078043596` SUCCESS — pełny Java25/Ghidra 12.1.4 PUBLIC build, installable ZIP i istniejące genuine synthetic safety regressions przeszły na tym samym HEAD.

**Granice DONE:** GA-11 potwierdza wyłącznie, że statyczne kandydaty exception/interrupt/VBR/ISR nie są automatycznie promowane do aktywnych przerwań. Nie dowodzi rzeczywistego wykonania ECU411, aktywnego VBR, enable/mask stanu przerwań, peryferyjnego IRQ, branch feasibility, latched SIMCR/MM, fizycznej mapy magistrali ani okablowania. Nie jest manualnym GUI ani Supervisor PASS i nie daje Review/Apply authority.

## GA-06 — formalny odbiór sourced profiles + SVD/RDL feasibility DONE (2026-12-08)

**GA-06: DONE wyłącznie według jawnego kryterium roadmapy** „Explicit model/version/page/bitfields/reset source; SVD/RDL feasibility”. [PR #461](https://github.com/bogkom/GhidrAssist/pull/461) został squash-merged jako `f7ee2c42fe834f45520434b26e26d0c632443845` z poprawionego exact HEAD `8ab14695118fddddf2744a17d17675fb3174da0a`, na którym zakończyło się **29/29 GitHub Actions workflow runs SUCCESS**.

**Formalna macierz GA-06 na jednym HEAD:**
- `Hardware profile sanity tests` run `48073608662` SUCCESS — generic CPU32 pozostaje bez modelowych map, MC68332 wymaga jawnego wyboru, istniejące profile zachowują jawne źródła i UNKNOWN reset jako `null`.
- `Hardware profile manifest preview tests` run `48073608600` SUCCESS — legacy schema v1 pozostaje zgodna, schema v2 dodaje wyłącznie preview-only `RESET register value mask page`; reset owner/width/mask/source page są fail-closed, brak RESET oznacza UNKNOWN, nie zero. Dwuprofilowe conflict matching obejmuje również reset value/mask i niezależną zmianę strony.
- `Hardware profile source coverage audit` run `48073608551` SUCCESS oraz `Hardware local PDF identity checksum tests` run `48073608522` SUCCESS — jawne page/source gaps pozostają widoczne, a lokalne bajty PDF mogą być tylko porównane z deklarowanym SHA, bez automatycznego dowodzenia edycji/strony/MCU.
- `GA-10/16 official MC68332UM PDF source and folio verification` run `48073608612` SUCCESS — bieżący wbudowany MC68332 profil korzysta z osobno SHA-pinned i źródłowo zweryfikowanego publisher manual evidence.
- `Hardware Analysis extension integration build` run `48073608442` SUCCESS — pełna Java25/Ghidra 12.1.4 PUBLIC integracja przeszła na tym samym HEAD.
- Dwa dodatkowe genuine-Ghidra workflow (`48073608440`, `48073608825`) początkowo zatrzymał Maven Central HTTP 429 przed testami produktu; ponowiono wyłącznie te failed joby na **niezmienionym** `8ab14695…` i oba zakończyły się SUCCESS.

**SVD/RDL feasibility:** nowy read-only `HardwareProfileExchangeFeasibility` zapisuje jawny wynik: CMSIS-SVD 1.3 i SystemRDL 2.0 są strukturalnie wykonalne dla hierarchii register/field/reset, ale **raw exchange data nie jest verified-import-ready**. GhidrAssist wymaga osobnego provenance adapter/sidecar z device model/version tam, gdzie potrzebny, manual ID/edition, publisher PDF SHA-256, physical/printed page mapping oraz register/field/reset source pages. Nie dodano parsera/importu SVD/RDL ani żadnej nowej Apply authority.

Pierwszy kandydat `c6019c45691f9dae0f90ebfac252dc0ea8a62c74` miał poprawnie odnotowany **FAILED** manifest test, ponieważ historyczna regresja nadal traktowała nowo obsługiwaną v2 jako „unsupported future schema”. Test poprawiono na rzeczywiście przyszłą v3 i wszystkie exact-head workflow wykonano ponownie; failure nie jest relabelowany jako PASS.

**Granice DONE:** GA-06 certyfikuje rozszerzalny, jawnie źródłowany model profilu i bezpieczne konflikt matching/feasibility. Nie dowodzi automatycznej tożsamości MCU, fizycznej mapy magistrali, rzeczywistego resetu, aktywnego MM/VBR/ISR, autentyczności dowolnego caller-supplied manifestu, arbitrary SVD/SystemRDL importu, Apply authority, manualnego GUI ani Supervisor PASS.

## GA-17 — formalny odbiór isolated Ghidra CI + rollback DONE (2026-12-08)

**GA-17: DONE wyłącznie według jawnego kryterium roadmapy** „Compile 12.1.4, record artifacts/hashes, reversible actual-Ghidra test”. Formalny pakiet [PR #460](https://github.com/bogkom/GhidrAssist/pull/460) wymusił trzy istniejące bramki na **jednym dokładnym HEAD** `d983e366d1d6eab62e6ebfa229ec275ee9ad1aae`; **3/3 GitHub Actions workflow runs SUCCESS**, squash `548e7c385bd54535d5e867d93a1a9ac946960bc7`.

- `Hardware Analysis extension integration build` run `48031795500` SUCCESS: SHA-pinned official Ghidra 12.1.4 PUBLIC, Java25 `buildExtension`, verified installable ZIP + `SHA256SUMS.txt`, Actions artifact, genuine disposable CPU32 production Apply/rollback, late rollback, collision refusal, idempotent positive Apply i niezależne reopen/persistence oraz istniejące real-Ghidra source-analysis regressions.
- `GA-05/08 real Ghidra pointer variables Review Apply Undo Redo` run `48031795660` SUCCESS: exact extension SHA, jawny Review/Apply, natywne Undo/Redo i stale-identity guards w izolowanym rzeczywistym Ghidra 12.1.4 Program.
- `GA-17 isolated Gradle dependency retry negative controls` run `48031795537` SUCCESS: retry jest skończony i ograniczony do dependency-resolution HTTP 429; compiler/mixed/arbitrary failures nie mogą zostać ukryte przez retry.

**Granice DONE:** odbiór dotyczy publicznej ścieżki GitHub Actions na syntetycznych/izolowanych projektach. Nie uruchamia ani nie certyfikuje prywatnego firmware ECU411, produkcyjnego projektu Ghidry, Wyse/Precision ani zatrzymanych workerów Supervisora; nie gwarantuje dostępności zewnętrznych Maven/GitHub serwisów i nie jest manualnym GUI/Supervisor PASS ani dowodem wykonania MCU.

## GA-12 — formalny odbiór resumable/version-aware analysis DONE (2026-12-08)

**GA-12: DONE wyłącznie według jawnego kryterium roadmapy** „Program identity, input hash, invalidation and resume regressions”. Formalny pakiet [PR #459](https://github.com/bogkom/GhidrAssist/pull/459) wymusił sześć wymaganych bramek na **jednym dokładnym HEAD** `d8625ab0951bc2f9514ff7052ed5d0c3a1f28564`; wszystkie przeszły SUCCESS. Dodatkowy współdzielony GA-17 negative-control również był SUCCESS. Squash: `9b4aa9b63ab9da5ab3aa7e10a42a96132a6a98fc`.

- `GA-02/03 plus GA-12 verified CALL checkpoint signature integration` run `48030761447` SUCCESS: zmiana post-CALL outputs / partial worklist unieważnia podpis checkpointu zamiast odziedziczyć stary stan.
- `Hardware completed-stage checkpoint regressions` run `48030761463` SUCCESS: immutable completed-stage checkpoint i stage epochs nie pozwalają opublikować starego/in-flight wyniku po zmianie generacji.
- `GA-12 durable completed-stage checkpoint safety` run `48030761458` SUCCESS: canonical bounded frame/checksum, bezpieczny slot/permissions, atomic replacement i fail-closed corrupt/noncanonical source.
- `GA-12 real Ghidra partial-function CFG resume and explicit invalidate` run `48030761353` SUCCESS: rzeczywista izolowana Ghidra 12.1.4 potwierdziła wznowienie częściowego fixed-point i jawne invalidation.
- `GA-12 real Ghidra durable CFG checkpoint across fresh JVMs` run `48030761599` SUCCESS: exact Program identity + fingerprint fields oraz świeże JVM-y potwierdziły cold compute, persisted reuse, edit-triggered recompute i explicit-clear recompute.
- `Hardware Analysis extension integration build` run `48030761560` SUCCESS: pełny Java25 build na SHA-pinned Ghidra 12.1.4 PUBLIC i istniejące genuine synthetic safety regressions przeszły na tym samym HEAD.
- Dodatkowy `GA-17 isolated Gradle dependency retry negative controls` run `48030761437` SUCCESS nie jest potrzebny do kryterium GA-12, ale potwierdził zachowanie wspólnego build-helpera.

**Granice DONE:** trwały checkpoint pozostaje opt-in i source-keyed. Odbiór nie uwierzytelnia złośliwego same-owner lokalnego writer'a, nie gwarantuje fsync/rename directory-entry persistence po utracie zasilania, nie odtwarza stanu modelu/LLM, nie dowodzi wykonania firmware ani fizycznego MM/CS/VBR/ISR, nie daje Apply authority i nie jest manualnym GUI/Supervisor PASS.

## GA-04 — formalny odbiór 12-row conditional chip-select table DONE (2026-12-08)

**GA-04: DONE wyłącznie według jawnego kryterium roadmapy** „12 separate rows, start/end/size, missing values UNKNOWN, model scope”. Formalny pakiet [PR #458](https://github.com/bogkom/GhidrAssist/pull/458) wymusił trzy istniejące bramki na **jednym dokładnym HEAD** `d9253d64c9e9667a59bead845da16bdf34e7b836`; **3/3 GitHub Actions workflow runs SUCCESS**, squash `ad12955e69ab287e47b9582499d3fd98fd238c92`.

- `Hardware Analyze three-part overview tests` run `48029185479` SUCCESS: `ChipSelectTableSelfTest` wymaga dokładnie 12 wierszy CSBOOT/CS0..CS10 także dla pustego i częściowego źródła, deterministycznego start/end/size dla znanego CSBAR, UNKNOWN bez CSBAR, PARTIAL bez CSOR/CSPAR, odmowy konfliktów/out-of-range oraz jednego funkcja-lokalnego snapshotu bez mieszania MM0/MM1, różnych PC/branch contextów. `HardwareReportOverviewSelfTest` wymaga tych samych 12 source-coverage rows tylko dla jawnie wybranego MC68332 i blokuje publikację niekanonicznego Overview.
- `Hardware profile sanity tests` run `48029185357` SUCCESS: generic CPU32 nie dziedziczy MC68332 chip-select semantics.
- `Hardware Analysis extension integration build` run `48029185459` SUCCESS: pełny Java25 build na SHA-pinned Ghidra 12.1.4 PUBLIC oraz istniejące izolowane genuine-Ghidra safety regressions przeszły na tym samym HEAD.

**Granice DONE:** tabela jest statyczną, warunkową hipotezą z lokalnych dowodów; nie dowodzi wykonania funkcji/gałęzi, latch MM0/MM1, fizycznej mapy magistrali, obecności zewnętrznego układu, aktywnego chip-selectu, Apply authority, manualnego GUI ani Supervisor PASS.

### Korekta spójności tabeli GA-07/GA-09

Tabela statusów została wyrównana z już istniejącym formalnym odbiorem **GA-07/09 DONE (2026-11-27)** zapisanym niżej w tej samej roadmapie. Nie jest to nowy PASS ani reinterpretacja historycznych kandydatów: GA-07 pozostaje przyjęty na podstawie kanonicznego Overview/Full Evidence/export/RAG agreement i genuine synthetic CodeBrowser evidence; GA-09 na podstawie deterministycznego MMIO explorer/Automation agreement i genuine synthetic CodeBrowser/Xvfb navigation evidence. Niezależny host manual-GUI/Supervisor PASS nadal nie jest twierdzony.

## GA-10/16 — formalny odbiór sourced bitfields + PDF/RAG provenance DONE (2026-12-08)

**GA-10 i GA-16: DONE wyłącznie według jawnych kryteriów roadmapy.** Formalny pakiet [PR #457](https://github.com/bogkom/GhidrAssist/pull/457) wymusił siedem istniejących bramek na **jednym dokładnym HEAD** `912ba2596327d98340d83088a330d16d8a5a0fea`; **7/7 GitHub Actions workflow runs SUCCESS**, squash `df7fcbec0d8e2f8352b9a528cdca3ea36ec583ec`.

**GA-10 — kryterium „Unknown fields UNKNOWN; model- and edition-specific source”:**
- `Hardware sourced bitfield decoder tests` run `48027754744` SUCCESS: explicit concrete device, exact width, complete literal and reviewed source are required; generic CPU32, unknown values, width mismatches and unsupported/unreviewed fields fail closed instead of inheriting MC68332 meaning.
- `Hardware profile sanity tests` run `48027754670` oraz `Hardware profile source coverage audit` run `48027754650` SUCCESS: generic CPU32 nie dziedziczy katalogu MC68332; jawny profil zachowuje model-specific register/module/source metadata oraz source-gap audit.
- Akceptacja dotyczy **zweryfikowanego mechanizmu i obecnie reviewed pól**; nie wymaga sztucznego wypełnienia wszystkich pozostałych bitów. Pola bez zweryfikowanego źródła mają pozostać UNKNOWN.

**GA-16 — kryterium „No auto-promotion of ambiguous PDF rows; page/edition evidence”:**
- `Hardware PDF physical/printed folio sequence regression` run `48027754939` SUCCESS: nieobsługiwane, niejednoznaczne i błędnie uporządkowane claims nie są promowane do printed-folio evidence; etykiety tabel/rysunków nie stają się stroną przez domysł.
- `GA-10/16 official MC68332UM PDF source and folio verification` run `48027754883` SUCCESS: dokładny 265-stronicowy NXP-hosted MC68332UM jest uwierzytelniany po SHA-256 przed ekstrakcją fizycznych stron i ponowną weryfikacją reviewed folio/excerpt witnesses.
- `GA-06/10/16 RAG PDF index digest and source integrity` run `48027754941` SUCCESS: citations wymagają jednego spójnego indeksowanego dokumentu i oficjalnego SHA z czasu indeksowania; wynik jawnie nie jest current-file authentication.
- `Hardware Analysis extension integration build` run `48027754786` SUCCESS: kompletny Java25/Ghidra 12.1.4 PUBLIC build i istniejące izolowane genuine-Ghidra safety regressions przeszły na tym samym HEAD.

**Granice DONE:** GA-10 nie oznacza, że każdy rejestr MC68332 ma rozpoznane bitfieldy; brak reviewed source nadal oznacza UNKNOWN. GA-16 nie uwierzytelnia aktualnego lokalnego pliku PDF na podstawie samego indeksu. Żaden z tych odbiorów nie dowodzi wykonania firmware, fizycznego stanu pinów, aktywnego MM/CS/VBR/ISR, rzeczywistego okablowania ECU411, Apply authority, manualnego GUI ani Supervisor PASS.

## GA-10/16 — 2026-12-08: frozen Port E/F publisher excerpt evidence MERGED (#456)

**[PR #456](https://github.com/bogkom/GhidrAssist/pull/456) MERGED:** exact HEAD `c47eedbb967eca5a96bb28ffeb08187fbf226874`, **26/26 GitHub Actions workflow runs SUCCESS**; squash `f8d892db8d239932f932645c780669627f1f4ca1`. Eight files changed. The D-8/D-9 Port E/F package now has a second, frozen publisher-text layer that matches the actual structure of MC68332UM instead of fabricating 64 independent prose claims: **6 bounded register-semantic excerpts** (PORTE, DDRE, PEPAR, PORTF, DDRF, PFPAR) plus **16 exact PEPAR/PFPAR assignment rows**. The existing independent 64-field diagram witness remains the per-bit name/mask source.

The frozen values originate from official publisher run `48010703187` on exact head `bcfc2aa1adb54e9e80030da96cc977a83fde2e67`: it first authenticated the NXP-hosted 265-page MC68332UM SHA-256 `02c2cb99738dd45a785798bba3e7dcc34bb0d54fb5fba42900e6ecb8356bf28a`, then extracted physical PDF 222/223 and produced exactly 6+16 clean normalized source units. They were reviewed and frozen only in a later commit. Final exact-head publisher CI independently re-derived the source and logged `PINNED MC68332UM PORT PUBLISHER EXCERPTS PASS semantics=6 assignments=16` plus the same full-PDF SHA. RAG source integrity, full Java25 extension build and genuine isolated Ghidra gates also passed.

The indexed `ga_mc68332_field_citations` Port view now requires complete 22-unit text evidence in addition to one indexed document, official index-time SHA and the 64-field structural witness. It reports indexed and frozen excerpt hashes. PE/PF and DDE/DDF explicitly use one register-level semantic excerpt plus structural per-bit masks; only PEPAR/PFPAR expose per-field assignment-row excerpts. **Hash equality remains `INDEXED_TEXT_NOT_CURRENT_FILE_AUTHENTICATION`** and is not physical pin/direction/bus/IRQ/MODCLK state, firmware execution or Apply authority. Generic CPU32 remains untyped. **GA-10/16 remain PARTIAL.**

## GA-10/16 — 2026-12-08: sourced MC68332 Port E/F fields and indexed citations MERGED (#455)

**[PR #455](https://github.com/bogkom/GhidrAssist/pull/455) MERGED:** exact HEAD `5fc98925e9398cf8ef0d04ee666ed8227b471b80`, **31/31 GitHub Actions workflow runs SUCCESS**; squash `f3f5445d011c675cd115bc1fa3fe15f760ad1ee0`. Twelve files changed. The explicit MC68332 profile now carries **64 reviewed single-bit fields** for eight existing 8-bit Port E/F registers from Motorola 1995 MC68332UM printed D-8/D-9 / physical PDF 222/223: PORTE0/PORTE1 PE7..PE0, DDRE DDE7..DDE0, PEPAR PEPA7..PEPA0, PORTF0/PORTF1 PF7..PF0, DDRF DDF7..DDF0 and PFPAR PFPA7..PFPA0. PEPAR assignments are SIZ1/SIZ0/AS/DS/RMC/AVEC/DSACK1/DSACK0; PFPAR assignments are IRQ7..IRQ1/MODCLK. Existing Table D-2 register geometry/access remains separately sourced on D-4/PDF218 and no resetValue is promoted.

The dedicated `HardwareSimPortFieldWitness` checks register geometry, exact field names/masks/meanings/source folios, D-8/D-9 diagram rows and direction/assignment semantics. Official publisher workflow run `48008171647` authenticated the **265-page** NXP-hosted manual SHA-256 `02c2cb99738dd45a785798bba3e7dcc34bb0d54fb5fba42900e6ecb8356bf28a` before extracting PDF 222/223 and logged `PINNED MC68332UM PORT E/F D-8/D-9 SOURCE PASS registers=8 fields=64`. RAG provenance, sourced bitfield decoder, profile/source audits, full Java25 extension build and genuine isolated Ghidra gates all passed on the same HEAD. The read-only `ga_mc68332_field_citations` surface now supports these eight registers only with explicit `device=MC68332`, one consistent indexed document and the official index-time SHA; output remains `INDEXED_TEXT_STRUCTURAL_SOURCE_NOT_CURRENT_FILE_AUTHENTICATION`.

**Granice:** static complete-byte latch/direction/assignment candidates are not physical pin levels, active directions, bus-control assertion, IRQ/MODCLK activity, firmware execution, current-file PDF authentication or Apply authority. No per-field frozen publisher excerpt hash is claimed yet; generic CPU32 remains untyped. **GA-10/16 remain PARTIAL.**

## GA-03/11/12 — 2026-12-08: retained joint JSR/VBR source inventory binding MERGED (#454)

**[PR #454](https://github.com/bogkom/GhidrAssist/pull/454) MERGED:** exact HEAD `e05a25a986535e705725a9c08270a7869e55b937`, **70/70 GitHub Actions workflow runs SUCCESS**; squash `d061d220f41fc5c883c2eab59f8110c10bb0c24f`. Production RESET / byte-witnessed indirect-JSR / MOVEC source pagination now retains a process-local source-binding receipt tied to exact inventory rows, omission/reset flags and one canonical source-function universe. The dedicated binder requires identical CALL/MM function entry sets **and direct adjacency**, replays RESET membership from the same root/CALL graph, and requires every indirect caller+exact target and MOVEC owner in that universe. The indirect target is deliberately **not** required as a direct-callee edge. Legacy structurally valid SourceInventory remains available for source-only tests but is explicitly unbound; production Report and Automation pagination refuse it, and every Automation page also reuses existing Program revision/generation/stage-epoch fences. The correlation/pagination core remains dependency-free so historical GA-12 standalone policy workflows keep compiling. Deterministic Java21 adversarial regressions, GA-12 checkpoint/completeness gates, atomic publication, full Java25 extension build, genuine same-Program Ghidra and all other triggered workflows passed on the exact HEAD. No retained receipt is durable authentication; durable CFG checkpoints still do not serialize this inventory. No executed JSR/RESET/MOVEC, active MM/VBR/ISR, physical mapping, manual GUI or Supervisor PASS inferred. **GA-03/11/12 remain PARTIAL.**

## GA-05 — formalny odbiór safe CPU32/model-specific Review/Apply DONE (2026-12-08)

**GA-05: DONE wyłącznie według jawnego kryterium roadmapy** „No model-inherited unsafe maps; collision/transaction/Undo tests”. Formalny pakiet [PR #453](https://github.com/bogkom/GhidrAssist/pull/453) wymusił sześć wcześniej istniejących bramek na **jednym dokładnym HEAD** `cdbaeba2ac700ddceef567758047ed42fe59b923`; **6/6 GitHub Actions workflow runs SUCCESS**, squash `56cd68b8bc6ee2be8c19ecaff9955b64d77b968b`.

**Macierz przyjętych kryteriów GA-05:**

- **Brak dziedziczenia modelu przez generic CPU32:** `Hardware profile sanity tests` run `47998448454` SUCCESS. `HardwareProfilesSelfTest` wymaga niekonkretnego CPU32 z pustymi katalogami register/module, jawnego wyboru MC68332 i odmowy nieznanego urządzenia.
- **CSBAR Review fail-closed:** `Hardware CSBAR Review/Apply source gate` run `47998448382` oraz `Hardware unified CSBAR Review safety` run `47998448432` SUCCESS. MM0/wrong-window, konflikty alternatyw, unknown/partial-width writes, alias/call uncertainty, incomplete CFG i lexical last-write-wins nie mogą zostać bezpiecznym modelem Apply; generic CPU32 nie publikuje MC68332 CSBAR proposals.
- **Jawna zgoda i dokładna tożsamość pointer variable:** `GA-05/08 review-only pointer variable identity and approval policy` run `47998448504` SUCCESS: exact type/storage, typed receipts, stale/revision/collision guards i brak auto-rename.
- **Rzeczywista syntetyczna Ghidra 12.1.4 Review/Apply/Undo/Redo:** `GA-05/08 real Ghidra pointer variables Review Apply Undo Redo` run `47998448304` SUCCESS. Log wymaga `PASSED_SYNTHETIC_REAL_GHIDRA_HEADLESS` oraz `GA05 GA08 REAL GHIDRA FUNCTION POINTER APPLY UNDO REDO PASS`.
- **Atomowy Apply/rollback i trwałość:** `Hardware Analysis extension integration build` run `47998448381` SUCCESS. Java21 atomic Apply contract, pełna Java25 kompilacja Ghidra 12.1.4 PUBLIC oraz production-JAR synthetic Apply potwierdzają m.in. `GA08 PRODUCTION APPLY ROLLBACK PASS`, late rollback bez surviving mutation, positive idempotent Apply, niezależny reopen, user-owned MEMORY refusal, post-refusal persistence i czwarty niezależny positive-CS reopen.

**Granice DONE:** odbiór GA-05 dotyczy bezpieczeństwa wyboru generic CPU32 vs jawny model oraz Review/Apply/Undo według tego kryterium. Nie oznacza DONE dla GA-08/13/17/18, nie dowodzi wykonania ECU411, aktywnego MM/CS/VBR/ISR, fizycznego mapowania magistrali, autorstwa człowieka/modelu, niezależnego manualnego GUI ani Supervisor PASS. Testy używały wyłącznie syntetycznych/izolowanych projektów i nie modyfikowały oryginalnego firmware ani produkcyjnego Program.

## GA-03 — 2026-12-08: source-bound byte-witnessed indirect JSR membership MERGED (#452)

**[PR #452](https://github.com/bogkom/GhidrAssist/pull/452) MERGED:** exact HEAD `3f7e4418f33c62d17ba6e2459909a2c2bff86e58`, **56/56 GitHub Actions workflow runs SUCCESS**; squash `691f3fb6452fb7b11bac86af3f2bdf6bf291b419`. Seven files changed. Production generic STORE/VBR MAY and MC68332 SIMCR/MM MAY reports now require every byte-witnessed register-indirect JSR caller and exact target Function to exist in the same immutable source graph, including witnesses later omitted by the 16-row display cap. The target is deliberately **not** required in caller direct adjacency: positive Java21 regressions use an empty direct-callee/calls list and still accept the exact byte-witnessed target, preserving the rule that indirect JSR evidence never creates a direct CALL/RESET/ISR edge. Missing caller/target identities fail closed only in the strict production lanes; legacy analyzers retain generic missing-target UNKNOWN behavior. Deterministic source MAY tests, RESET/indirect/VBR source correlation, full Java25 extension build and genuine CPU32 adjacent/bounded indirect-JSR gates passed. No branch feasibility, executed indirect CALL, direct reachability, active VBR/ISR, MM latch, physical mapping, manual GUI or Supervisor PASS inferred. **GA-03 remains PARTIAL.**

## GA-01/11 — 2026-12-08: production RESET membership source binding MERGED (#451)

**[PR #451](https://github.com/bogkom/GhidrAssist/pull/451) MERGED:** exact HEAD `c61d4123ffdff1ddd4e255f63dcbc06adf21a62e`, **58/58 GitHub Actions workflow runs SUCCESS**; squash `2f5df3620f485d7027c30b52cd149726c6d4371e`. Five files changed. Production image-zero and relocated-VBR vector publication now replays the RESET root against the same immutable direct-CALL graph with the same 6-depth/128-node bounds before accepting the captured `resetVisited` set. Exact visited identities must match; unresolved/truncated replay cannot be published complete. Extra `incomplete=true` remains legal for independent evidence-display loss, and the no-root state is restricted to null root, recognized=false, empty visited set, incomplete=true. Legacy lower-level vector APIs remain available; `GhidraHardwareFlowService` uses the strict source-bound lanes. Deterministic `HardwareResetFlowSelfTest`, static vector/RESET regression, full Java25 extension and genuine isolated Ghidra gates passed. One unrelated GA-12 disk-restore build initially failed Maven HTTP 429 before product compilation; only that job was retried on unchanged HEAD and then passed three independent real-Ghidra JVMs. No branch feasibility, executed RESET/CALL/ISR, active VBR, MM latch, physical mapping, manual GUI or Supervisor PASS inferred. **GA-01/11 remain PARTIAL.**

## GA-01/11 — 2026-12-08: one handler-rooted generic vector source tree MERGED (#450)

**[PR #450](https://github.com/bogkom/GhidrAssist/pull/450) MERGED:** exact HEAD `d99f1ba5f7d02f35ced8fe590ba25db1a9e80d9e`, **26/26 GitHub Actions workflow runs SUCCESS**; squash `fd6b0d4063ff2eb0117c7f19966a4b9fc8a1a8e6`. Three files changed. Generic CPU32 vector/RESET public STORE, MOVEC/VBR, UNKNOWN/MISSING and DEPTH/NODE frontier paths must now fit one handler-rooted source tree: local cycles, conflicting parents, inspected-vs-uninspected endpoint reuse and duplicate skipped endpoint claims are refused. No artificial examined-node count is invented because the public Row carries none; valid shared-root sibling witnesses remain accepted. Deterministic source regression, full Java25 extension build and genuine isolated Ghidra 12.1.4 headless gates passed. #448 changed disjoint files and merged cleanly; exact-head #450 CI does not certify the later combined product tree. No executed RESET/CALL/ISR, active VBR, MM latch, physical mapping, manual GUI or Supervisor PASS inferred. **GA-01/11 remain PARTIAL.**

## GA-10/16 — 2026-12-08: sourced MC68332 RSR reset-status fields MERGED (#448)

**[PR #448](https://github.com/bogkom/GhidrAssist/pull/448) MERGED:** exact HEAD `2dc39755e6ad6c798c22a220e83c27c269c0b9a5`, **31/31 GitHub Actions workflow runs SUCCESS**; squash `5e07d616bc9b0231f61d04067f5969c4c4731347`. Twelve files changed. The explicit MC68332 profile now models seven RSR reset-cause status fields from Motorola 1995 MC68332UM D.2.4, printed D-7 / physical PDF 221: EXT 0x80, POW 0x40, SW 0x20, HLT 0x10, LOC 0x04, SYS 0x02 and TST 0x01; bit 3 remains uninterpreted, RSR stays READ_ONLY and no fixed reset value is invented. Dedicated bounded source witness, bitfield decoder and indexed RAG citation view preserve the static-status caveat. Official publisher workflow run `47994531613` verified the pinned 265-page MC68332UM before extracting page 221 and matched **7/7 frozen per-field excerpt SHA-256 pins**; RAG index/source integrity, profile/source tests, Java25 full extension and genuine isolated Ghidra gates passed on the same HEAD. The existing 15-field SIMCR/SYNCR exact excerpt ledger remains separate and unchanged. #447/#449 changed disjoint files and merged cleanly; exact-head #448 CI does not certify the later combined product tree. No observed RSR byte, actual reset cause, executed RESET, active VBR/ISR, physical mapping, manual GUI or Supervisor PASS inferred. **GA-10/16 remain PARTIAL.**

## GA-11 — 2026-12-08: shared vector-MM source witness inventory MERGED (#449)

**[PR #449](https://github.com/bogkom/GhidrAssist/pull/449) MERGED:** exact HEAD `b278e45aeaa970e2474623f8adea6b6b5265a205`, **25/25 GitHub Actions workflow runs SUCCESS**; squash `17b5677b903e362b217dfb810eee040b0b5b6378`. Two files changed. Public MC68332 vector-handler MM rows now require MM/alias/UNKNOWN/frontier paths to fit one bounded per-root BFS inventory: their inspected union must fit `examined`, repeated path identities and conflicting parents are refused, and an uninspected/missing endpoint cannot simultaneously be reported as observed. Existing root-only zero-visit MISSING_TARGET/BATCH_CUTOFF cases remain valid. Deterministic Java21 vector-MM regressions, full Java25 extension build and genuine isolated Ghidra gates passed. #447 and the roadmap checkpoint changed disjoint files and merged cleanly; exact-head #449 CI does not certify the later combined product tree. No vector pointer becomes a CALL edge; no active VBR/ISR, MM latch, execution, physical mapping, manual GUI or Supervisor PASS inferred. **GA-11 remains PARTIAL.**

## GA-02/03 — 2026-12-08: source-bound production CALL inventory MERGED (#447)

**[PR #447](https://github.com/bogkom/GhidrAssist/pull/447) MERGED:** exact HEAD `ce9f893da2e50fe286c1f75a1a75b60937fa9e8a`, **56/56 GitHub Actions workflow runs SUCCESS**; squash `b798f2ff6109f8a293b7fa496eac9b0851bda822`. Four files changed. The production Ghidra interprocedural SIMCR/MM report now binds every CALL row to the same decoded function graph: the caller must exist, a resolved target must be an actual canonical direct-callee edge, unresolved CALLs require owner unknown-control evidence, selected callers must exist in the graph, and a CALL PC cannot precede its claimed function entry. The legacy partial-graph source-only analyzer remains available without new authority. Deterministic Java21 source regressions and genuine Ghidra integration gates passed. The full extension job initially failed during Maven dependency HTTP 429 before product compilation; only that job was retried on unchanged HEAD and passed. No branch feasibility, executed CALL, first/latched SIMCR/MM, physical bus, active VBR/ISR, manual GUI or Supervisor PASS inferred. **GA-02/03 remain PARTIAL.**

## GA-11 — 2026-12-08: reconstructed RESET effect-path integrity MERGED (#446)

**[PR #446](https://github.com/bogkom/GhidrAssist/pull/446) MERGED:** exact HEAD `77d36bd9017090131a2e5fb8ef5abce33772db51`, **25/25 GitHub Actions workflow runs SUCCESS**; squash `cdfa82a8747cfb02c6cd6be9337398dea7256aed`. Three files changed. Public RESET effect reports now reject malformed/cyclic paths, odd RESET roots, unordered or duplicate sites, conflicting PC ownership, contradictory visited-function status, inconsistent BFS parents and excessive shared visited inventory. Independent graph replay now also verifies the exact omitted-frontier edge count. Deterministic source regressions and full extension/genuine Ghidra gates passed. No runtime RESET, physical MMIO, active VBR/ISR, manual GUI or Supervisor PASS inferred. **GA-11 remains PARTIAL.**

## GA-01/03/11 — 2026-12-08: bounded Listing inspection accounting MERGED (#445)

**[PR #445](https://github.com/bogkom/GhidrAssist/pull/445) MERGED:** exact HEAD `caa4d534c2d22b8cccf21db65bd52798f9b9e2df`, **26/26 GitHub Actions workflow runs SUCCESS**; squash `0532966e273e380b6e30150066a313070fc59f5b`. Five files changed. Independent 200000-function scan cap, exact inspected instruction counts including rejected coordinates, boundary-crossing source refusal and cancellation checks. Java source and genuine CPU32 Listing-gap/empty-inventory checks and full extension gate passed. #444 changed disjoint files; clean merge verified. Exact-head tests do not certify the later combined product tree. No runtime RESET, physical MMIO, active VBR/ISR, manual GUI or Supervisor PASS inferred. **GA-01/03/11 remain PARTIAL.**

## GA-13 — 2026-12-08: bounded receipt inputs MERGED (#444)

**[PR #444](https://github.com/bogkom/GhidrAssist/pull/444) MERGED:** exact HEAD `8d1abb5f00805ebb80d223acc1702e015c3a2576`, **30/30 GitHub Actions workflow runs SUCCESS**; squash `b9e1102e1662334403b64cd4312c9b4856f81a6e`. Four files changed. Public audit rows and observations enforce consistent input bounds; receipt decoders precheck string lengths before UTF-8 conversion while retaining byte limits. Twelve added source assertions, full extension and genuine isolated Ghidra gates passed. GA-12 CFG Undo/Redo job 145068608377 initially failed Maven HTTP 429 before product compilation after three bounded attempts; only that job retried on unchanged HEAD and passed. No append-only history, authenticated actor, manual GUI or Supervisor PASS inferred. **GA-13 remains PARTIAL.**

## GA-15/18 — 2026-12-04: exact terminal source completeness handoff MERGED (#442)

**[PR #442](https://github.com/bogkom/GhidrAssist/pull/442) MERGED:** initial HEAD `ba974cca23be4840fff05012f3844a8e74c0788e` 12/12 SUCCESS; updated with current master without rewriting history, exact HEAD `054e33fe77ef02740d085ac77dc0ffe1a9664f51` **12/12 GitHub Actions workflow runs SUCCESS**; squash `b6d74305a0985e7cd87733d0acf60dc34b1eb303`. Eight files changed. Terminal source completeness is captured under the findings monitor, pinned across data and empty terminal pages, and required for exact live preflight and Java Review import. Legacy servers can archive incomplete only. Java/Python source regressions, full extension build and genuine isolated Ghidra CodeBrowser/ReAct/RPC/CLI tests passed. No inherited Apply authority, manual GUI or Supervisor PASS inferred. **GA-15/18 remain PARTIAL.**

## GA-12 — 2026-12-04: canonical completed-stage checkpoint frame MERGED (#443)

**[PR #443](https://github.com/bogkom/GhidrAssist/pull/443) MERGED:** exact HEAD `07c7fafb107ae11e936c1f7579d892d81a46fe63`, **28/28 GitHub Actions workflow runs SUCCESS**; squash `4c45799d63575c094441b6cfb039eb8ca30637ee`. Two files changed. Shared writer/reader prefix requires exact canonical modified-UTF fields, magic and MCU flag, with no format migration. Rehashed alternate encodings of all six UTF fields refused; canonical Unicode/NUL, empty/oversize refusal preserving prior bytes, exact 4 MiB payload and recovery tested. Full extension build and genuine isolated Ghidra gates passed. Branch-convergent job 144515665507 initially failed on Maven dependency HTTP 429 before product compilation; only that job retried on unchanged HEAD and passed. No ancestor-directory trust, same-owner authentication, manual GUI or Supervisor PASS inferred. **GA-12 remains PARTIAL.**

## GA-13 — 2026-12-03: combined function and pointer rename receipt audit MERGED (#441)

**[PR #441](https://github.com/bogkom/GhidrAssist/pull/441) MERGED:** exact HEAD `aa046f68ace4d08a1dce7bfb991ee054e74512e4`, **48/48 GitHub Actions workflow runs SUCCESS**; squash `c6e5c6f05a101668c9b9e12c5c4f42c3f15cc18a`. Eight files changed. Existing Hardware Analysis Rename audit CSV action now exports a combined 26-column schema for surviving function and typed pointer receipts, with one exact Program revision and import SHA, category counts, typed identities, state/rationale, and counted source-loss markers. Existing separate audit APIs unchanged. Java21 combined audit 35 assertions PASS (job 144434261799). Real two-JVM Ghidra save/reopen, pointer Undo/Redo, stale export refusal, exact three surviving receipts, and full Java25 extension build PASS. GA-12 partial-function genuine job 144434262302 failed dependency HTTP 429 before product compilation after bounded attempts, passed on retry of that job alone on unchanged HEAD. No append-only historical event journal, authenticated actor, inherited authority, manual GUI PASS or Supervisor PASS inferred. **GA-13 remains PARTIAL.**

## GA-15/18 — 2026-12-03: offline Agentic iteration history MERGED (#440)

**[PR #440](https://github.com/bogkom/GhidrAssist/pull/440) MERGED:** exact HEAD `df3cd4c550a35ae9ff80d71e27ff76006b4e249d`, **8/8 GitHub Actions workflow runs SUCCESS**; squash `f26b208c46afbeb02408f77aad983bfaf2b2b98d`. Five files changed. New CLI agentic-history-checkpoint/verify/read, separate strict 2 MiB SHA-256 envelope, atomic mode-0600 no-overwrite write, exact run/Program/import SHA/shared findings revision/state/loss counters through terminal fence, contiguous absolute ordinals and UTF-16 limits. Deterministic Python regressions, genuine CodeBrowser ReAct HTTP/CLI history capture, cancellation/Program switch refusal, offline verification after exit, and Java25 extension build passed. No findings completeness, model state restoration, Review/Apply, tool authority or manual GUI/Supervisor PASS inferred. **GA-15/18 remain PARTIAL.**

## GA-01/03/11 — 2026-12-03: bounded decoded RESET site report MERGED (#439)

**[PR #439](https://github.com/bogkom/GhidrAssist/pull/439) MERGED:** corrected exact HEAD `7f761c00db5deee1175d568d9a38179b6ee1007d`, **64/64 GitHub Actions workflow runs SUCCESS**; squash `963aa50a40712fa7328e7c01591b926d1fee7996`. Main Hardware Analysis CFG Markdown now publishes independently decoded STORE/MOVEC source PCs for selected effect-bearing functions in the observed exact-entry RESET direct-CALL subset; bounded to at most 100 selected functions, 200000 decoded instructions, 80 retained sites. Exact omissions, scoped Listing completeness, default address space, cancellation and revision/epoch fence. Genuine Ghidra direct, interior and computed CALL RESET controls, stale replay and scoped decoder acceptance passed. Initial HEAD `d99f2bc98fef42d579c8498d1b645b190e562edc` had 62/64 SUCCESS; Agentic real Program failed Maven HTTP 429 before product test, genuine decoder cancellation fixture failed because monitor cancellation was not explicitly enabled. Corrected fixture enables cancellation and asserts cancelled precondition before decoder; full exact-head CI and Java25 extension build passed. No manual GUI PASS, complete firmware source inventory, runtime RESET/ISR/MM, Apply or Supervisor authority inferred. **GA-01/03/11 remain PARTIAL.**

## GA-01/03/11 — 2026-12-03: retained decoded RESET instruction sites MERGED (#438)

**[PR #438](https://github.com/bogkom/GhidrAssist/pull/438) MERGED:** exact HEAD `24dddbdfe11c016dbaef8d1acdafb31d2c6bd698`, **26/26 GitHub Actions workflow runs SUCCESS**; squash `990c4d2c914508b31b2113aa308b9854b9add2ab`. Six files changed. Java21 bounded source regressions and genuine CPU32 headless jobs 144306977706/144306978423 passed, including explicit one-site cap, retained STORE, exact omitted MOVEC count, strict-mode equivalence and actual Listing gap refusal. Full Java25 Ghidra 12.1.4 PUBLIC extension and isolated synthetic gates passed. New opt-in retained correlation distinguishes source decode incompleteness from display-only loss, preserves positive static CALL source chains, carries exact omissions and prevents global negatives. Existing strict join unchanged in scope; true incomplete source still refused. Not yet wired into Hardware Analysis GUI/report. No executed RESET, active VBR/ISR, physical MMIO or Apply authority inferred. **GA-01/03/11 remain PARTIAL.**

## GA-17/18 — 2026-12-03: strict pinned Gradle retry across eleven genuine workflows MERGED (#437)

**[PR #437](https://github.com/bogkom/GhidrAssist/pull/437) MERGED:** exact HEAD `cc3f93a9fd1dbd9671aff86a40ff78a7d4dd81de`, **12/12 GitHub Actions workflow runs SUCCESS**; squash `50fa1351b7a9c43ba6991c3066959452cd82f0a9`. Eleven genuine headless workflows (GA-02/12/18), one source contract regression and the existing retry gate updated in a 13-file CI-only package. The SHA-pinned Ghidra 12.1.4 archive and Java25 builds use the fixed isolated extraction root, shared pinned Gradle 9.7.1 network policy and at most three dependency-only HTTP 429 attempts. Original functional assertions, extension receipts and artifact policies unchanged. Both failed jobs 144299706967 (CFG revision Undo/Redo) and 144299704891 (package B) exhausted the bounded retry on Maven HTTP 429 before product tests, then passed after retrying only those jobs on unchanged HEAD. #436 and its roadmap changed disjoint files; clean merge verified, exact-head CI does not certify the later combined product tree. No local host, manual GUI or Supervisor PASS inferred; transient network failure can still block builds. **GA-17/18 remain PARTIAL.**

## GA-06/10/16 — 2026-12-03: TPU control and conventional parameter RAM sources MERGED (#436)

**[PR #436](https://github.com/bogkom/GhidrAssist/pull/436) MERGED:** exact HEAD `3e7cae89ad568d81ff69d7bba5758c0138c19008`, **30/30 GitHub Actions workflow runs SUCCESS**; squash `f8bda1b337b63b11f6f140148378a821aba3dc1b`. Six files changed. Publisher SHA-pinned MC68332UM run 47118810017 confirms **120/120 TPU conventional entries** and 267 assertions: 20 control registers, 100 normally used channel parameter words. Table D-5/D-6, printed D-30/D-37, physical PDF 244/251. All 237 existing profile entries now have numeric PDF-page claims; the 28 other physical TPU RAM words described in section 7.2.6 (PDF 157) are not assigned invented channel roles. Parameter RAM access remains UNKNOWN; existing addresses, widths, no-field/unknown-reset and unknown-write policy preserved. Source check retains SIM 49/49 access-labelled and separate 26/26 CS address rows, TPURAM/QSM 67/67. Full Java25 Ghidra 12.1.4 PUBLIC extension and isolated genuine synthetic gates passed. The sole failed leaf-return job 144297001719 had Maven HTTP 429 before product tests and passed on retry of that job only on unchanged HEAD. No dynamic hardware or full bitfield/physical RAM coverage, authenticated local RAG source, manual GUI or Supervisor PASS inferred. **GA-06/10/16 remain PARTIAL.**

## GA-06/10/16 — 2026-12-03: TPURAM and QSM register and queue sources MERGED (#435)

**[PR #435](https://github.com/bogkom/GhidrAssist/pull/435) MERGED:** exact HEAD `1a5a4df4dd33b820138676691dcf923a50c99b04`, **30/30 GitHub Actions workflow runs SUCCESS**; squash `b60591f9f0ee4b3390a3b030d577bac02276b96d`. Publisher SHA-pinned MC68332UM run 47116836444 confirms **67/67 profile entries** and 84 assertions: 3 TPURAM registers, 16 QSM registers, 48 queue RAM elements derived from exact inclusive byte ranges. Table D-3/D-4, D-16/D-18, physical PDF 230/232. Split byte order, access class and queue endpoints checked; previous SIM and field witnesses also passed. All existing register offsets, widths, no-field/unknown-reset and unknown-write policy preserved. Full Java25 Ghidra 12.1.4 PUBLIC extension and isolated genuine synthetic gates passed. The sole failed package B job 144289973206 failed dependency downloads with Maven HTTP 429 before product tests; only that job was retried and passed on unchanged HEAD. No active runtime privilege, queue content, SPI/IRQ execution, manual GUI or Supervisor PASS inferred. **GA-06/10/16 remain PARTIAL.**

## GA-06/10/16 — 2026-12-03: expanded SIM Table D-2 register source coverage MERGED (#434)

**[PR #434](https://github.com/bogkom/GhidrAssist/pull/434) MERGED:** corrected exact HEAD `2d6142936494059e30b265b60180144b55091d31`, **30/30 GitHub Actions workflow runs SUCCESS** on this HEAD; squash `eab356bb1027025ab40beb22049d364b2d986f70`. Earlier candidate heads failed source tests for the changed SYNCR citation and noncanonical RSR page label; these were corrected without changing field masks or register geometry. Earlier genuine-Ghidra dependency resolution also failed before product tests. On final HEAD only the failed overview/CFG genuine-Ghidra job (Maven HTTP 429 before product tests) was retried and passed on unchanged SHA. Java21 source tests, full Java25 Ghidra 12.1.4 PUBLIC extension and isolated genuine synthetic gates passed. Publisher PDF SHA verified, official run 47113039063 confirms **49/49 access-labelled SIM rows**, 26/26 CS address rows, 15/15 pinned field excerpts and 10/10 protection/timer field sources. Added access/page metadata for 16 previously incomplete SIM definitions, SYNCR access citation and exact RSR table citation; existing addresses, widths, bitfield masks, write/reset policies unchanged. CSBAR4 blank table access cell remains outside this access audit, prior access hypothesis unchanged. No active MCU/MM/IRQ, physical bus, arbitrary RAG authenticity, manual GUI or Supervisor PASS inferred. **GA-06/10/16 remain PARTIAL.**

## GA-13 — 2026-12-03: disclose source loss across one-line CSV audit exports MERGED (#433)

**[PR #433](https://github.com/bogkom/GhidrAssist/pull/433) MERGED:** exact verified HEAD `7fe2720229fab5f95b5bd26dddce55d54a58dd0b`, **28/28 GitHub Actions workflow runs SUCCESS** on this HEAD; squash `a7a8c6a2c87c60c5cf4260c02d16150faa939829`. Five files changed. Shared Review/function rename/typed pointer rename CSV source-loss detection includes CR, LF, NUL, U+2028 and U+2029 normalization independently of clipping/UTF-16 repair. Each affected row is counted once; explicit incomplete-export markers and separate row omission counts preserved. Existing safe cell rendering and formula protection, original transactional receipt bytes, live audit states, Review/Apply/Undo policy are unchanged. Java21 source regressions and full Java25 Ghidra 12.1.4 PUBLIC extension/isolated integration passed. No append-only history, authenticated actor, manual GUI or Supervisor PASS inferred. **GA-13 remains PARTIAL.**

## GA-06/10/16 — 2026-12-03: consistent field excerpt and cross-folio register evidence MERGED (#432)

**[PR #432](https://github.com/bogkom/GhidrAssist/pull/432) MERGED:** exact verified HEAD `0adfe302e5d7043e03027f4c540d3dc29ebf5922`, **27/27 GitHub Actions workflow runs SUCCESS** on this HEAD; squash `2ec05383d4e4faa27c49844d954b18a158c94be0`. Five files changed. Java21 citation and table regressions, official SHA-pinned MC68332UM verification, full Java25 Ghidra 12.1.4 PUBLIC build and genuine isolated synthetic Ghidra passed. Publisher logs confirm 15/15 exact pinned field excerpts (SIMCR/SYNCR), 26/26 CS address rows (physical PDF 218/219), and 10/10 protection/timer field sources. Positive citation receipts now require a canonical bounded reviewed heading/meaning slice, valid UTF-16 and consistent publisher-pin claim; invalid index digest metadata remains UNKNOWN. Repeated register rows across D-4/D-5 fail closed. No existing masks, verified excerpt digests or folio assignments changed. #430's independently merged durable-store files and roadmap do not overlap this PR; exact-head results do not certify the later combined tree. No active hardware, physical bus, arbitrary RAG authenticity, new profile import, Review/Apply, manual GUI or Supervisor PASS inferred. **GA-06/10/16 remain PARTIAL.**

## GA-12 — 2026-12-03: durable checkpoint publication and canonical framing MERGED (#430)

**[PR #430](https://github.com/bogkom/GhidrAssist/pull/430) MERGED:** initial exact HEAD `57230370d0db5d99f833c7789499bf33e73390e2` had 28/28 SUCCESS; non-rewriting merge of then-current master #429 into branch produced exact verified HEAD `22d86417dec13782bf63a1d97f023762eaa288fd`, **28/28 GitHub Actions workflow runs SUCCESS** on this HEAD. The scaled-index genuine Ghidra job initially failed during Maven dependency HTTP 429 even after the bounded retry; only that failed job was retried and passed on unchanged HEAD. Squash `29204656946b399e3291ab986eb115cf84107e45` after #431 and its roadmap checkpoint. The two #430 changed file blobs were independent of #431 (RESET witness and regression) and documentation; clean merge confirmed, no conflicting changes. Exact-head tests are not attributed to the subsequent combined tree.

Completed-stage file publication forces the framed payload/checksum to storage before atomic rename and rechecks directory and destination safety; nonregular, symlink or shared-writable existing slots are refused, not overwritten. Read rejects noncanonical MCU flag bytes even when rehashed. Regression covers valid replacement/restore, unsafe slots, invalid frame, and no temporary checkpoint after refusal. Java21 source plus full Java25 Ghidra/isolated synthetic gates. No guarantee of directory-entry persistence after power loss, authentication against same-owner adversaries, model-session restoration, Program edits, hardware execution, manual GUI PASS or Supervisor acceptance. **GA-12 remains PARTIAL.**

## GA-11 — 2026-12-03: RESET handler and distinct frontier receipts MERGED (#431)

**[PR #431](https://github.com/bogkom/GhidrAssist/pull/431) MERGED:** exact HEAD `3458e4842d03ae0313292300cd81a53f64107879`, **26/26 workflow runs SUCCESS** on this SHA; squash `c43c63928588b62cf6189815bdbe07f63485fab9`. The first NOP/MOVEQ indirect JSR genuine-Ghidra job failed during Maven dependency HTTP 429 before product tests; only that failed job was retried on unchanged HEAD and passed. Java21 RESET witness and Java25 full build/genuine synthetic integration gates passed. RESET root and jointly inspected handlers cannot be reported negative or unknown, repeated paths are refused, repeated raw adjacency counts distinct frontier edges only, and malformed odd CPU32 targets remain explicit uninspected frontiers. Static source integrity only, not executed RESET, active IRQ/VBR or physical MCU mapping. **GA-11 remains PARTIAL.**

## GA-02/03 — 2026-12-03: canonical CALL-site inventory and shared batch receipts MERGED (#429)

**[PR #429](https://github.com/bogkom/GhidrAssist/pull/429) MERGED:** exact verified HEAD `d44836ec0f48c8aff5c7e16db534eb86f76426f9`, **27/27 workflow runs SUCCESS** as confirmed from GitHub Actions; squash `bf8c579b46b4a1762c88070c5d9bd4693b176bf7`. Canonical caller/PC/target observations no longer duplicate source rows or inflated omissions; distinct candidate targets and selected-caller priority are preserved. Inconsistent target summaries and impossible source totals are refused, raw adjacency cap precedes copying/sorting. Existing Java21 source and Java25 genuine Ghidra gates apply. **GA-02/03 remain PARTIAL.**

## GA-11 — 2026-12-02: shared RESET BFS parent integrity MERGED (#428)

**[PR #428](https://github.com/bogkom/GhidrAssist/pull/428) MERGED:** exact verified HEAD `eb89494889b0a3a896885f86778f0c17f3f4151b`, **26/26 workflow runs SUCCESS** confirmed from GitHub Actions; merge `6aef06cf189a0e3da9193f528a0b97b6704114ef`. Shared inspected RESET BFS parent paths agree across ISR, STORE, MOVEC/VBR, unresolved CALL and frontier prefixes, while distinct incoming frontier edges remain visible. Deterministic convergent BFS and conflicting-parent negative cases. **GA-11 remains PARTIAL.** No manual GUI or Supervisor PASS is claimed by these checkpoints.

## GA-06 — 2026-12-01: deterministic unverified cross-manifest register aliases MERGED (#427)

**[PR #427](https://github.com/bogkom/GhidrAssist/pull/427) MERGED:** exact candidate source HEAD `5aac11a66817822c2a7454e8aae51cf7582a81c2` passed **25/25 GitHub Actions workflow runs SUCCESS** on that SHA, including Java21 strict external profile comparison/manifest source regressions, complete Java25 Ghidra 12.1.4 PUBLIC extension integration and isolated genuine synthetic Ghidra headless/MMIO/CSBAR/ISR/CFG suites. Squash on `master` `22500488e054fb09994e3be75ee8d136cfd4ccc0`. Three files changed: production `HardwareProfileManifestComparison.java`, deterministic `HardwareProfileManifestComparisonSelfTest.java`, and the existing GA-06 manifest documentation.

Cross-manifest read-only register overlap discovery now sorts **both independently supplied register inventories** in canonical case-independent name order before selecting possible aliases. The same structurally valid but unverified left/right profiles with differently ordered TSV REGISTER rows yield identical candidate overlap counts, retained source-pair detail and comparison presentation, unaffected by arbitrary source enumeration priority at the 100-finding display boundary. Java21 adversarial regressions cover independently reversed left/right source inventory, valid 8/16/32-bit overlapping register apertures and exact source-pair ordering. Existing no-import, Review/Apply, source uncertainty and 4 KiB aperture safeguards remain unchanged.

This is deterministic **comparison of unverified MCU profile claims**, not authentic PDF edition/page verification, selected actual silicon identity, MM latch, physical chip-select wiring, executed firmware, active ISR/VBR, a manual GUI PASS or Supervisor approval. No private ECU411 original firmware, production Ghidra Program, user profile, local Wyse/Precision, Supervisor worker/timer or secrets used. **GA-06 remains PARTIAL.**

## GA-15/18 — 2026-12-01: revision-pinned Agentic iteration history over Automation API MERGED (#426)

**[PR #426](https://github.com/bogkom/GhidrAssist/pull/426) MERGED:** corrected exact verified source HEAD `7f50b24bab49998473cf20a73cb3e35d57a4ce61`, **12/12 GitHub Actions workflow runs SUCCESS** on this exact SHA; squash to `master` `fb17ea41c287e8366cedd94e5c6cdb48ee5989b8`. Changed ten files: production `FindingsCache`, `AgenticEvidenceRegistry`, `AutomationServer`, CLI, two Java21 source regression suites, Python CLI negative tests, genuine CodeBrowser/ReAct/Bearer RPC controller and GA-15/GA-18 documentation. Gates included Java21 and Python source contracts, complete Java25/Ghidra 12.1.4 PUBLIC extension integration, real isolated synthetic Ghidra/Xvfb/CodeBrowser, agent cancellation/late callback/Program switch, read-only Review-copy tests and genuine model-scripted ReAct native tool → authenticated HTTP JSON-RPC → separate CLI test. CUA structural tests remain **BLOCKED** for host-based manual acceptance, not falsely marked manual-GUI or Supervisor PASS.

The versioned process-local iteration-history API exposes immutable bounded chronological summary pages with original one-based ordinals, retained and total accepted counts, previously omitted entries, `sourceIncomplete` and `historyIncomplete` flags, and a shared monotone source revision. `AgenticEvidenceRegistry.historyPage` checks exact Program object, modification revision, imported binary SHA, run identity and pinned generation to prevent cross-run stitching. New local Bearer-protected `agentic.history.page` and `ghidrassist-agent agentic-history` expose the same read-only evidence without introducing model execution, replay or Apply authority; nonzero offsets require exact run, Program and source revisions. Tests cover retained-window loss, stale cursors, untrusted raw text, authorization refusal and switching active Programs.

An earlier candidate `51e30424f00cbde6b75c2e354007fb4dff9dd4b9` had **FAILED** source-contract checks: its Python negative test incorrectly assumed the existing CLI would reject invalid cursors *before loading* the local session receipt. Corrected SHA tests that malformed cursors do not issue any RPC after this already-established local session load; no failed result was promoted to PASS. These are **static and synthetic evidence-integrity** improvements, not proof of actual firmware instruction execution, verified human authorship, resumed LLM state, complete source findings from history alone, MCU bus state, manual GUI or Supervisor approval. No private ECU411 firmware, production Ghidra Program, user profile, external LLM, local Wyse/Precision, Supervisor worker/timer or secrets used. **GA-12/15/18 remain PARTIAL.**

## GA-17/01/12 — 2026-12-01: pinned GA-01 and GA-12 dependency-429 recovery MERGED (#425)

**[PR #425](https://github.com/bogkom/GhidrAssist/pull/425) MERGED:** exact corrected tested HEAD `8aba248d5e7aff49fd68adf1ac7d12f077e79bde`, **both workflow runs SUCCESS (4/4 jobs)**: GA-01/02/03/11 static vector/RESET correlation `46673708153` (Java21 source and Java25 full-extension genuine isolated CPU32 synthetic Ghidra), GA12 isolated project copy `46673708144` (source regressions and Java25 full-extension genuine multi-process project snapshot/restore/reopen). Squash on `master` `92230963bfd0de4dd75bfa784d9d21537bd65d99`. Five files changed: two Actions workflows and three Python source-contract regression suites.

Both genuine-Ghidra jobs now verify the exact official Ghidra 12.1.4 PUBLIC release ZIP against SHA-256 `ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db` **before** unpacking into the isolated runner directory. Both invoke the previously deterministic-tested pinned-wrapper preflight followed by strict, maximum-three-attempt `buildExtension` retry only for Maven dependency-resolution HTTP 429; they retain existing extension provenance, source witnesses, corrupted snapshot refusal and authorized persisted-project checks. Workflow change triggers now include the preflight/retry helpers.

The initial candidate `82f6289afee136c786950e3e1c975d71cb265021` was **FAILED**: an older GA-01 source contract still required dynamic authenticated release discovery and GA-12 full build hit Maven Central HTTP 429 across all three bounded attempts. The source contract was changed to check the pinned release integrity; subsequent exact corrected SHA successfully passed both complete workflows. The initial failures are not relabeled PASS. No proprietary ECU411 firmware, production Ghidra Program, local Wyse/Precision, Supervisor worker/timer or secrets used. This improves deterministic CI and external dependency resilience, **not** guaranteed Maven availability, formal Supervisor PASS, manual GUI PASS or executed MCU hardware state. **GA-17/01/12 remain PARTIAL.**

## GA-02/03/11 — 2026-12-01: shared CALL BFS parent-tree integrity MERGED (#424)

**[PR #424](https://github.com/bogkom/GhidrAssist/pull/424) MERGED:** exact verified source HEAD `8e67166c9f6e926e2f0d79065d6aa0d573807d9a`, **31/31 GitHub Actions workflow runs SUCCESS** on that SHA; squash on `master` `c8aeee876cd35384bda8e2bca071dba54a9b64ad`. Five files changed (two production Java classes, two Java21 deterministic regression suites, source-witness documentation). Gates included Java21 source-only, full Java25/Ghidra 12.1.4 PUBLIC extension integration and isolated genuine synthetic Ghidra headless. No failed check was reclassified as PASS.

Public transitive SIMCR/MM and generic STORE/VBR direct-CALL receipts now reject source chains that claim different BFS parents for the same function identity even if the distinct visited-node union fits the claimed budget. Positive-visit reports cannot pretend their root is entirely missing or a root-only skipped batch frontier. Legitimate shared-prefix source siblings, canonical convergent BFS, and explicit zero-visit MISSING_TARGET/BATCH_CUTOFF remain supported. These checks certify only **internal static provenance consistency**, not Program-byte authenticity, a feasible/executed CALL or RESET path, latched SIMCR/MM, physical chip-select wiring or active VBR/ISR. **GA-02/03/11 remain PARTIAL.** No original ECU411 firmware, production Ghidra Program, user profile, local Wyse/Precision, Supervisor worker/timer or secrets used.

## GA-17 — 2026-12-01: isolated pinned Gradle dependency-429 retry MERGED (#423)

**[PR #423](https://github.com/bogkom/GhidrAssist/pull/423) MERGED:** initial source commit `4689afc57897f037a64cda2ed86499eff1e48fff`, extended adversarial mixed-failure test `7e8032d622daa8ca9981321fd500014c0ad2f7ab`, two-parent master integration `6c06dd3e01c22834b200fecef6d876e4b9f9cad4`, exact verified final HEAD `afc2cf919b3343e9711dc5b8f5f15bfc360c4ef6`; **9/9 GitHub Actions checks SUCCESS**, squash on `master` `98f8dd1136b6bf40982606d4b28886cf858409df`. CI included deterministic pure-shell negative/recovery tests, source-only controls, Java25/Ghidra 12.1.4 PUBLIC full extension and five genuine isolated synthetic Ghidra headless suites.

The finite GA-17 helper reuses **only** the SHA-256-pinned, isolated official Ghidra 12.1.4 wrapper in GitHub Actions, after its existing distribution/network preflight. It performs at most three unchanged `--no-daemon buildExtension` attempts with bounded backoff **only after** a failed build reports both dependency resolution trouble and HTTP 429. Java compilation errors, combined 429+compiler failures, arbitrary missing artifacts, invalid arguments or altered Gradle SHA-256 fail without retry; tests exercise positive 429 recovery, persistent 429 refusal and each negative case using a no-network mocked Gradle wrapper. Five already SHA-verified GA-02/03 CPU32 headless workflows (two-hop, argument, indexed, scaled-wrap, indirect-call RESET XREF) now use the helper, preserve all original extension ZIP and synthetic output assertions, and rerun when the helper changes. **Other CI workflows are unchanged** and may still experience external Maven throttling. This is GitHub Actions resilience, not guaranteed third-party availability, formal Supervisor PASS, Ghidra production host test or completion of all GA-17 gates. **GA-17 remains PARTIAL.** No original ECU411 firmware, production Ghidra Program, user profile, local Wyse/Precision, Supervisor worker/timer or secrets used.

## GA-02/03 — 2026-12-01: shared transitive SIMCR/MM source ledger MERGED (#422)

**[PR #422](https://github.com/bogkom/GhidrAssist/pull/422) MERGED:** exact verified source HEAD `896a1334351aa3251aa30676900d6fd1d2b53c1e`, **29/29 GitHub Actions checks SUCCESS**, squash to `master` `b2e5245098d2baaaad86229e760ebb66c02ccca2`. One first-run genuine Ghidra job failed **before product tests** when Maven Central returned HTTP 429 resolving Gradle dependencies; only that job was retried on unchanged SHA and passed. Java21 interprocedural source regression, full Java25 Ghidra 12.1.4 PUBLIC build and genuine isolated synthetic Ghidra headless gates passed on exact head.

The read-only public CALL-site SIMCR/MM receipt now requires matched typed source chains for every positive MM/alias claim, a concrete cutoff for every limited BFS, and a noncyclic UNKNOWN source chain; genuine cycle-only uncertainty remains source-honest without invented CALLEEs. Zero-visit known roots are only missing targets or exhausted batch budget, never closed negatives. Distinct MM/alias/UNKNOWN/source witness prefixes are reconciled against the shared inspected-function count; uninspected frontier identities cannot masquerade as an observed source. Duplicate function identity in a purported shortest witness path is rejected. Unresolved computed CALLs remain target-UNKNOWN; 32-bit CPU32 source identities are not silently mapped to selected MCU 24-bit hardware. Static source integrity **does not prove** execution, first SIMCR write/latched MM, physical CS wiring or active VBR/ISR. **GA-02/03 remain PARTIAL.** No original ECU411 firmware, production Ghidra Program, local Wyse/Precision, Supervisor worker/timer or secrets used.

## GA-11 — 2026-12-01: shared RESET-to-ISR source certificate MERGED (#421)

**[PR #421](https://github.com/bogkom/GhidrAssist/pull/421) MERGED:** exact tested HEAD `d8daa065a1d3e1bc57a6b51290d4bd85462d94fa`, **29/29 GitHub Actions checks SUCCESS**, squash on `master` `305bf2e41185d0cfc1a29f7d2a94fe9bf4d0e215`. Two first-attempt genuine-Ghidra jobs failed during Gradle external dependency resolution (Maven Central HTTP 429 or missing transient metadata) **before product tests**. Each affected job was retried alone on unchanged SHA and passed. Java21 source and static-correlation regressions, full Java25 Ghidra 12.1.4 PUBLIC extension and isolated genuine synthetic Ghidra all passed on exact head; no failure was silently promoted to PASS.

The public RESET→ISR handler `Report` now enforces canonical ascending vector order, consistent exact handler aliases and shortest source path, and a cross-witness union of inspected functions that fits the claimed BFS visit count; an uninspected frontier endpoint cannot masquerade as an observed handler/STORE/MOVEC/CALL source. Distinct legitimate frontier edges remain visible. These **static source** relations do not establish active VBR/ISR, executed RESET, MCU memory map or physical wiring. **GA-11 remains PARTIAL.** No original ECU411 firmware, production Ghidra Program, local Wyse/Precision, Supervisor worker/timer or secrets used.

## GA-15 — 2026-12-01: inert evidence Markdown and honest empty iteration preview MERGED (#420)

**[PR #420](https://github.com/bogkom/GhidrAssist/pull/420) MERGED:** initial source work `291488b0fbd81d25cb666d67115ed4dae958d28d`, corrected adversarial regression literals `39e13ebfd5779a4ba368a12b7d61bd4106642155`, integrated with exact `master` into tested two-parent HEAD `725936f48a3013ea80c6c11f5864c67f402d050d`; **8/8 GitHub Actions checks SUCCESS**, squash on `master` `e6efef5c47be63fe496b9495fb923969508e9f09`. Tests included Java21 findings-budget and source-registry regression, complete Java25/Ghidra 12.1.4 PUBLIC extension, and genuine isolated synthetic Ghidra agent/CodeBrowser integration.

The four `FindingsCache` text presenters now render tool-derived facts, evidence, tool identifiers and model iteration summaries as inert inline Markdown: HTML and special Markdown syntax escaped, line/format controls neutralized. Source pages retain unmodified inputs and exact revisions; display-only escaping does **not** declare valid source incomplete. A zero/negative iteration-history preview discloses all hidden retained summaries and any actual prior source-history loss, instead of an empty response. This is presentation hardening, **not** detection of semantic prompt injections or authentication of observations, executed MCU state, AI decisions or Apply approval. **GA-15 remains PARTIAL.** No original ECU411 firmware, production Ghidra Program, user profile, local Wyse/Precision or Supervisor was used.

## GA-02/03/11 — 2026-12-01: shared CALL-source witness inventory MERGED (#419)

**[PR #419](https://github.com/bogkom/GhidrAssist/pull/419) MERGED:** exact verified source HEAD `243bd43f335d35f3bc87e8df08229aec9086c77e`, **31/31 GitHub Actions checks SUCCESS**, squash on `master` `9debb02e380ad8eb108c4334256b7a67d87b72b6`. One genuine-Ghidra job initially failed during extension dependency download (**Maven Central HTTP 429**, before product tests). Only that failed job was retried on unchanged SHA and passed. Java21 source regression, full Java25 Ghidra 12.1.4 PUBLIC build and genuine isolated synthetic Ghidra checks succeeded.

A public `HardwareCallEffects.Detailed` now validates the union of observed source witness prefixes against the shared inspected-node budget and rejects a missing/cutoff function identity that simultaneously appears as an inspected function. Nonrecursive, nontruncated `unresolved` results also require an explicit unknown-source witness rather than silently promoting absence to a closed result. This is **static source consistency**, not executed CALLs, selected MCU bus/CS wiring, MM latch, active VBR/ISR or formal GUI/Supervisor PASS. **GA-02/03/11 remain PARTIAL.** No original ECU411 firmware, production Ghidra Program, local Wyse/Precision or Supervisor was used.

## GA-02/03/11 — 2026-12-01: typed direct-CALL effect source-witness completeness MERGED (#418)

**[PR #418](https://github.com/bogkom/GhidrAssist/pull/418) MERGED:** initial source commit `9ec698bc7c8cd36a1eb3d55112aa2177be27f8e1` integrated with `master` via ordinary two-parent commit (no history rewrite) to exact tested HEAD `f8888d982fb50c21cf63cf13cf6a005730c6266b`, **30/30 GitHub Actions checks SUCCESS**, squash on `master` `f7552d4ac82a24357aeccc43ba856a691ea4f72a`. Java21 static-correlation and source-only checks, complete Java25/Ghidra 12.1.4 PUBLIC extension build, and genuine isolated synthetic Ghidra (including CALL/RESET/indirect MMIO evidence) passed on the exact combined HEAD.

The public `HardwareCallEffects.Summary` cannot declare a zero-visit graph completed/negative or a truncated frontier with no root visit. The public `Detailed` record now requires an actual typed shortest source witness for every positive transitive STORE/MOVEC-VBR flag and every claimed depth/node cutoff. A zero-visit source is acceptable only as an explicit root-only `MISSING_TARGET` witness and unresolved state; fake `UNKNOWN_FLOW` or longer uninspected routes are refused. Deterministic regressions cover adversarial public records and legitimate missing-root, observed effect and bounded frontier controls. This guards **static direct-CALL source certification**, not executed CALLs, first SIMCR/MM write, latched MM, physical CS wiring, active VBR/ISR or human GUI acceptance. **GA-02/03/11 remain PARTIAL.** No original ECU411 firmware, production Ghidra Program, user profile, local Wyse/Precision, Supervisor worker/timer or secrets used.

## GA-11 — 2026-12-01: relocated MOVEC-to-VBR source-plan public integrity MERGED (#417)

**[PR #417](https://github.com/bogkom/GhidrAssist/pull/417) MERGED:** initial source candidate `735a1bbfdd39e989e99326ad1474ac938a0fd155`, corrected exact tested HEAD `b2b6a148dc93da42bcb7b080edc32af9a5e83f04`, **26/26 GitHub Actions checks SUCCESS**, squash on `master` `38ab8ee4a73098f8a09103a821d81e25cf3b87da`. An initial Java21 negative case caught an `IndexOutOfBoundsException` when an untrusted public Plan claimed a table base even though its eligible count was zero; the corrected head now rejects it with a controlled `IllegalArgumentException`. The two Java21 source-only gates, complete Java25/Ghidra 12.1.4 PUBLIC extension build and genuine isolated synthetic Ghidra gates were rerun and passed on the exact corrected SHA; earlier candidate results were not reused.

Public relocated-VBR `Row` and `Plan` records now reject mismatched source words/table states, duplicated or noncanonical MOVEC PCs, invalid/duplicated/out-of-aperture table bases, contradictory unknown/invalid/eligible counts, false table-scan or row-display truncation flags, and a forged priority/order when all MOVEC sites are visible. When text display is capped, only provable upper/lower bounds from the visible prefix are enforced, never inferred hidden sources. Valid full 32-bit CPU32 source words above MC68332 24-bit selected range remain visible but ineligible as table memory reads. These are **static source certificates**, not executed MOVEC instructions, selected VBR/ISR activation, bus remapping or physical MC68332 hardware state. **GA-11 remains PARTIAL.** No original ECU411 firmware, production Ghidra Program, local Wyse/Precision, Supervisor worker/timer or secrets accessed.

## GA-06/10/16 — 2026-12-01: canonical MC68332UM Table D-2 source-report integrity MERGED (#416)

**[PR #416](https://github.com/bogkom/GhidrAssist/pull/416) MERGED:** original source work `6205b81a48a674f205cf9e325cc66c39e81f2bd9` plus exact current `master` integrated without rewriting history into tested two-parent HEAD `834f680b5e1b74477f7d3ea9808bae19ab9fb21a`; **28/28 GitHub Actions checks SUCCESS**, squash on `master` `56c700ed2c8009b50d36fe9c24ad24554240ff3f`. Gates include Java21 deterministic publisher-row witness regression, official MC68332UM PDF SHA/folio source verification for Table D-2 printed D-4/D-5 (physical PDF pages 218/219), complete Java25/Ghidra 12.1.4 PUBLIC extension and genuine isolated synthetic Ghidra headless.

The public 26-row source-witness Report constructor now requires all canonical reviewed CS register entries in exact order, re-derives matched/missing/conflicting counters from individual row states and refuses invented profile offsets/widths, inconsistent totals, reordered/missing rows and attempts to inherit concrete MC68332 register claims in generic CPU32. Valid missing source page rows remain explicit UNKNOWN, not silently trusted. These structural and publisher-source checks do **not** prove ECU411 firmware execution, selected MM latch, asserted CS wiring, a user's local/RAG PDF authenticity, manual GUI or formal Supervisor PASS. **GA-06/10/16 remain PARTIAL.** No original ECU411 firmware, production Ghidra Program, user profile, Wyse/Precision or Supervisor was accessed or changed.

## GA-02/03 — 2026-12-01: two-hop CALL source report invariants MERGED (#411)

**[PR #411](https://github.com/bogkom/GhidrAssist/pull/411) MERGED:** original source HEAD `44a4aad3beb4e724023118b9f0146dbf273b0ba4` was integrated with the current `master` by a regular two-parent commit (no history rewrite); exact combined tested HEAD `35532035e6fd380eb4185b40a0ea45c099f1f217`, **29/29 GitHub Actions checks SUCCESS**, squash on `master` `c57bb26f4da76c880c0911265191c4b9c612aa38`. One first-run genuine Ghidra job failed **before product tests** because Maven Central returned HTTP 429 during Gradle dependency resolution; that job alone was retried on the unchanged exact combined SHA and passed. Gates include Java21 isolated source regressions, complete Java25/Ghidra 12.1.4 PUBLIC extension and genuine synthetic CPU32 Ghidra/Automation headless tests.

The public two-hop CALL register-flow evidence now refuses contradictory terminal disposition counters, more tracked/unknown STORE observations than successful leaf-step capacity, duplicate or conflicting source STORE rows, missing known register-source context, unresolved addresses emitted as if resolved, and hidden operand/value metadata on control-flow-only steps. Legitimate dual STORE instructions and independent outer caller contexts retain their separately sourced evidence. Source-only provenance cannot prove executed nested CALLs, latched SIMCR/MM, physical CS wiring or active VBR/ISR; GA-02/03 remain **PARTIAL**. No original ECU411 firmware, production Ghidra Program, user profile, local Wyse/Precision or Supervisor was used.

## GA-06 — 2026-12-01: distinct manual-document claims in external profile comparison MERGED (#415)

**[PR #415](https://github.com/bogkom/GhidrAssist/pull/415) MERGED:** exact verified source HEAD `ce3470e8f608ef6c59ad0b0cc9a6d682ab7546af`, **27/27 GitHub Actions checks SUCCESS**, squash to `master` `f48efa8cc6ec5f78ae0853bf1be7481a7eeb44f4`. Checks included Java21 strict external manifest parsing/comparison, complete Java25 Ghidra 12.1.4 PUBLIC extension build, and genuine isolated synthetic Ghidra headless. A comparison of two unverified profile manifests now reports independent changes in claimed manual ID, HTTPS URL, edition and PDF SHA-256, even if all MODULE/REGISTER/FIELD values and numeric page labels agree. These differences are counted in bounded findings with stable `DOCUMENT:*` keys; UNKNOWN checksum is not an authenticated match, and case-only digest spelling changes are not flagged. Public report schema retains its legacy constructor, rejects forged discrepancy totals and Unicode formatting-control injection. External sources remain claims: no PDF bytes/authenticity verified, no MCU identity inferred, no imported symbols/regions, no Apply. **GA-06 remains PARTIAL.** No original ECU411 firmware, production Ghidra project, Wyse/Precision or Supervisor was used.

## GA-13 — 2026-12-01: read-only pointer receipt CSV source-loss ledger MERGED (#414)

**[PR #414](https://github.com/bogkom/GhidrAssist/pull/414) MERGED:** exact source HEAD `1e2d7a56593911c7c361585c4b049f95082ebef8`, **28/28 GitHub Actions SUCCESS**, squash on `master` `59548a3e3b81b900be0f2580ecd361878ecd5844`. Checks included Java21 scoped-pointer receipt audit and Review policy, complete Java25/Ghidra 12.1.4 PUBLIC extension and genuine isolated synthetic Ghidra (including pointer Apply/Undo and persisted JVM evidence). The read-only 18-column receipt CSV now counts clipped long-but-valid source identities once per affected row and appends `INCOMPLETE_AUDIT_SOURCE` / `EXPORT_INCOMPLETE` rather than claiming exact display coverage. Unclipped rows retain the existing schema, stored typed identity and explicit Review/Apply/Undo authorization are unchanged. **GA-13 remains PARTIAL**: local digest/receipt integrity is not authenticated actor history, firmware execution, physical MC68332 behavior or formal Supervisor PASS. No ECU411 original Program or local Wyse/Precision/Supervisor used.

## GA-05/08/13 — 2026-12-01: lossless pointer-variable Review and receipt identity MERGED (#412)

**[PR #412](https://github.com/bogkom/GhidrAssist/pull/412) MERGED:** exact verified source HEAD `ca3d486c9b3593647c8ab1e22cbf990b4de45996`, **28/28 GitHub Actions checks SUCCESS**, squash on `master` `9d60c57c16ff2476941296b678c108f84590a345`. Validation covered deterministic Java21 scoped-variable Review/receipt tests, a complete Java25 Ghidra 12.1.4 PUBLIC extension build, genuine isolated synthetic Ghidra pointer Review/Apply/Undo and persisted two-JVM Ghidra receipt checks. A Java21 local-variable shadowing error on the prior candidate SHA was corrected and the full exact-head checks reran green; old checks were not reused.

Typed pointer receipt fields (storage, before/after names, import metadata and typed identity), live read-only observations, public audit Rows/Snapshots and Review observations now reject unmatched UTF-16 surrogate units rather than allowing Java UTF-8 replacement to conflate distinct evidence strings. Valid supplementary Unicode still round-trips. The patch changes two production Java classes, two deterministic source regressions and existing approval documentation. This is operation/source-input integrity, not a signature, human/model actor attribution, HighVariable equivalence, automatic permission to Apply, executed MCU behavior or formal Supervisor PASS. **GA-05/08/13 remain PARTIAL.**

## GA-15 — 2026-12-01: omitted short tool source and bounded synthesis preview accounting MERGED (#413)

**[PR #413](https://github.com/bogkom/GhidrAssist/pull/413) MERGED:** exact verified source HEAD `355f39db0f78ac0e0a6b1901ef5fff15c918b6b8`, **8/8 GitHub Actions checks SUCCESS**, squash on `master` `a359c6a10fdf1ff0076cc9419ca612efa685c040`. Java21 findings-cache and registry tests, complete Java25 Ghidra 12.1.4 PUBLIC extension build and genuine isolated synthetic Ghidra CodeBrowser/ReAct/Automation CLI and checkpoint CI succeeded. Independent source-only and genuine Ghidra checks were read on the exact candidate SHA.

The retained-finding extractor deliberately skips nonblank tool lines below 20 characters: it now marks these missed original source units as **SOURCE INCOMPLETE** (including brief MMIO-like address/value lines), invalidates old finding-page revisions and prevents terminal `SUCCESS` from laundering source omission; blank-only separators remain harmless. Read-only text renderers additionally disclose exact **PREVIEW ONLY** omissions for per-fact truncation, detailed evidence shortened to 200 characters, last-ten history previews and explicitly hidden history, without changing fully retained source completeness or run authorization. Two deterministic Java21 self-tests and existing GA-15 documentation cover negative/positive boundaries. **GA-15 remains PARTIAL.** No original ECU411 firmware, production Ghidra Program, user profile, local Wyse/Precision, Supervisor worker/timer or private data was touched. Ghidra synthetic CI PASS is not manual GUI or formal Supervisor PASS; source analysis never proves execution, latched SIMCR/MM, active ISR/VBR or physical MC68332 CS wiring.

## GA-01/02/03/11 — 2026-11-27: bounded RESET frontier omissions and acyclic CALL-source witness acceptance MERGED (#400, #401)

**[PR #400](https://github.com/bogkom/GhidrAssist/pull/400) MERGED:** exact tested source HEAD `d0860e461799e629eb0f9b7d2ba737842369132d`, **28/28 latest GitHub Actions SUCCESS**, squash on `master` `47605dc9a22eefdc626cc68863fdc148c4feec8f`. Two initial real-Ghidra jobs failed **before compilation** because Maven Central returned HTTP 429; both were selectively rerun on the unchanged source SHA and passed. Gates included deterministic Java21 RESET/vector self-tests, complete Java25 Ghidra 12.1.4 PUBLIC extension and genuine isolated synthetic Ghidra headless/Automation-related CI. `HardwareResetHandlerWitness` previously kept at most 100 unknown frontier routes while silently losing additional observed source CALL frontier edges from an input of up to 200,000 edges. The `Report` now carries an exact bounded `omittedFrontierEdges` count, marks an **INCOMPLETE FRONTIER INVENTORY**, and never treats dropped destinations as unreachable. Java21 regression: 150 distinct missing direct CALL targets yield 100 displayed + **50 omitted**; edge permutations are deterministic and exactly 100 displayed is not falsely reported as truncated. Public report validation rejects fake complete reports with unresolved CALLs/frontiers, definite negative handler status under incomplete RESET, missing-root/status mismatch, inspected-node budget overclaims and looping/nonshortest source chains. The preexisting record constructors remain available with an explicit zero-omission default.

**[PR #401](https://github.com/bogkom/GhidrAssist/pull/401) MERGED:** exact tested combined HEAD `8af904ba4f69993ed35d0be7229f0c05a7e8301a`, **33/33 latest GitHub Actions SUCCESS**, squash `73cb9da72512e806e6cd1de9964904593a21a6f5`. One pre-build Maven Central HTTP 429 run was selectively retried on the unchanged SHA. Required gates covered Java21 `HardwareCallEffects`/`HardwareResetFlow` source-only tests, complete Java25 Ghidra 12.1.4 PUBLIC extension, actual isolated synthetic CPU32 Ghidra headless and relevant Automation/CodeBrowser tests. The head includes reviewed #400 master as its second Git parent (without rewriting history), so CI validated the combined source changes. The PR diff against master was exactly four production/regression Java files. Both independent public source-evidence contracts now refuse a supposedly shortest RESET/CALL path that repeats a function ID; `HardwareCallEffects.SourceWitness` also refuses a DEPTH/NODE cutoff with no edge leading to an uninspected destination. Legitimate root-only MISSING_TARGET, convergent/recursive decoded callgraphs, separately marked recursion uncertainty, original source limits and canonical input ordering remain intact.

**Acceptance boundary:** GA-01/02/03/11 remain **PARTIAL**. These records prove consistency of **bounded, read-only, statically decoded source-path candidates**; they do not authenticate arbitrary external report reconstruction, prove actual RESET/CALL/ISR execution, active VBR/IRQ, SIMCR/MM latch, physical MC68332 chip-select mapping or Ghidra Review/Apply entitlement. A real *synthetic* Ghidra CI PASS is not manual GUI PASS or formal Supervisor PASS. No original ECU411 firmware, production Ghidra project, Wyse/Precision local tests, Supervisor queue/timer/worker, secrets or user files were accessed or modified.

## GA-01/02/03/11/12 — 2026-11-27: consistent full-width CPU32 P-code/direct MMIO source semantics MERGED (#398)

**[PR #398](https://github.com/bogkom/GhidrAssist/pull/398) MERGED:** exact tested HEAD `a526a2ce5b9deb4b4e5d882d2e7670bfb6427a64`, **78/78 latest GitHub Actions checks SUCCESS**, squash on `master` `04d1c062648687fa5a649767b06e31c552b0ee69`. Two initial native-reopen jobs failed before Java compilation due Maven Central HTTP 429; only those failed jobs were retried on the **unchanged** HEAD and then passed. Gates include Java21 source-only P-code/direct CFG and GA-12 durable function-stage regressions, a complete Java25 Ghidra 12.1.4 PUBLIC extension build, genuine isolated synthetic CPU32 Ghidra headless, and independent three-JVM checkpoint restart. Checks correspond to this exact SHA, not a historical PASS.

The previous GA-01/11 high-source guard in the register flow still had an independent low24 alias path: raw `HardwarePcodeConstantMath.externalAddress`, direct RAM-output P-code, decoded Listing `absolute`, `HardwareDataflow.resolve(STORE_DIRECT)` and independent GA-12 `HardwareDurableFunctionStages.sourceAddress` each truncated an arbitrary high CPU32 word before checking its meaning. Such a value `0x01FFFA00` could be silently shown as a SIMCR source `0x00FFFA00` even when register-based source evidence correctly returned UNKNOWN. These paths now share `HardwareDataflow.possibleExternalAddress`: explicit in-range MCU24 sources remain possible, arbitrary high/out-of-CPU32-width addresses fail closed to UNKNOWN, and only canonical sign-extended negative 16-bit source forms retain **conditional MAY** evidence. Indexed-store arithmetic remains separately modeled, not conflated with an arbitrary direct source.

New Java21 regressions reject the high SIMCR-like `0x01FFFA00`, high VBR-like `0x01000800`, noncanonical `0x80000000` and 33-bit direct inputs; preserve legitimate `0x00FFFA00` and canonical negative-source candidates; ensure an unknown direct STORE invalidates stale known 16-bit SIMCR words. GA-12 tests independently save/load the true UNKNOWN high-direct fixed point and refuse substitution of a forged low24 result; valid signed-direct replay is retained. The patch changes four production Java files and three deterministic Java21 regression sources.

**Acceptance boundary:** GA-01/02/03/11/12 remain **PARTIAL**. Source CPU32 MAY addresses, CFG reachability and synthetic Ghidra cannot prove actual ECU411 firmware execution, enabled SIMCR MM latch, selected VBR/ISR, physical chip-select decoding, manual GUI PASS, formal Supervisor PASS or Apply permission. No original firmware, production Ghidra project, local Wyse/Precision or Supervisor timers/workers were used.

## GA-12 — 2026-11-27: exact pre/post Ghidra source fingerprint before durable CFG publication MERGED (#396)

**[PR #396](https://github.com/bogkom/GhidrAssist/pull/396) MERGED:** tested HEAD `bfcde08074dfeeba6d623fe8c6242202471d9244`, **37/37 latest GitHub Actions checks SUCCESS**, squash on `master` `2a70c9148099a6332529429d2489a02c72c25860`. The failed pre-build runs caused by Maven Central HTTP 429 were selectively retried on the **same** source SHA and passed. Gates include Java21 deterministic source-only key drift tests, full Ghidra 12.1.4 PUBLIC Java25 extension build, genuine isolated synthetic Ghidra headless and independent native-reopen checkpoints. Earlier successful checks were not rerun solely to reconfirm unchanged product code.

An opt-in durable completed CFG report can no longer be written under a full-input key captured only AFTER running the analysis: `HardwareFlowStageCache` captures a full Ghidra source fingerprint **before** the CFG walk even when an explicit `clear()` suppressed reuse of the old disk source. The original explicit-clear skip-disk-read / skip-per-function-restore behavior is preserved. `HardwareDurableStageStore.saveIfSameSource` refuses publication unless the original and final immutable keys agree in **all** fields (exact project identity, imported file SHA, complete Listing/source fingerprint, installed analyzer JAR SHA, language and MC68332 selection), or either capture is missing. A mismatch does not touch the prior valid checkpoint; the existing synchronized stage epoch / Program revision safety and atomic rename remain independent publication gates. Deterministic Java21 tests exercise every key difference, null captures and preservation of prior bytes.

**Acceptance boundary:** GA-12 remains **PARTIAL**. This is opt-in restart integrity, not a MAC/authentication of another local writer and not a proof of runtime firmware execution, physical bus/MM/ISR state, formal Supervisor PASS or authorization to Apply/Undo. No ECU411 firmware, production Ghidra Program, local Wyse/Precision or Supervisor workers/timers were used.

## GA-15 — 2026-11-27: terminal ReAct source-revision receipt MERGED (#395)

**[PR #395](https://github.com/bogkom/GhidrAssist/pull/395) MERGED:** exact tested HEAD `294a773d55e55306c14c2e91a45e741f3ee397ab`, **8/8 latest GitHub Actions SUCCESS**, squash `fd04e2a55b8affbbb7ab08f4cd9c71a6d854e8c9`. Checks included Java21 bounded findings/registry regressions, complete Ghidra 12.1.4 PUBLIC Java25 extension and real isolated synthetic Ghidra/CodeBrowser/Automation ReAct tests. The earlier self-test used the wrong exception helper; corrected on the final SHA without changing the production gate.

Previously a mutable `FindingsCache` could receive a new (even fully retained, lossless) finding, score edit or short iteration summary AFTER a run was first marked `SUCCESS`, and the same opaque run token could still return `EvidencePage.complete=true`. The registry now pins the synchronized findings/source revision at first terminal SUCCESS and requires the exact same revision to certify a page; later mutations stay inspectable but **cannot** reclassify the old finished run as complete. Every nonblank new iteration summary also advances the pagination/source revision even if no text is omitted; old cursors fail closed, while blank callbacks remain no-ops. Repeated terminal callbacks cannot re-freeze old runs, and `clear()`/repopulation cannot launder their evidence. A genuinely new run with an independent cache can complete again.

**Acceptance boundary:** GA-15 remains **PARTIAL**. Terminal `SUCCESS` only describes a finished bounded local analysis, not model truthfulness, complete unseen evidence, manual GUI PASS, runtime ECU state, privileged Review/Apply or formal Supervisor acceptance. The GA-15 source-loss criteria merged in #393 remain preserved separately.

## GA-01/02/11/12 — 2026-11-27: full-width CPU32 source and durable replay MERGED (#389)

**[PR #389](https://github.com/bogkom/GhidrAssist/pull/389) MERGED:** exact tested HEAD `a7fc26569e8aa26bbf4771714e36b0f693f852d7`; **54/54 latest GitHub Actions checks SUCCESS** after selective retry of one failed pre-test Maven Central HTTP 429; squash on `master` `a4e469b027fb940ff3454a3b340a393fc7fb5633`. Required Java21 source regressions, Java25 full Ghidra 12.1.4 PUBLIC extension build, real isolated synthetic CPU32 Ghidra headless, indexed two-hop JSR, relocated MOVEC/VBR, durable function-stage verification and independent restart CI succeeded on that exact HEAD. Earlier source-only Java21 and native indexed-operand regressions were real failures, fixed before the final build; passing a previous SHA was not treated as acceptance.

The bounded `HardwareDataflow` source evaluator rejects arbitrary full CPU32 values whose low 24 bits match a plausible source: e.g. `0x01000800` for `MOVEC D0,VBR` or `0x01FFFA00` for indirect MMIO cannot silently become low MCU24 addresses. Precisely decoded canonical signed `MOVEQ` (8-bit), `MOVEA.W` (16-bit) and existing sign-extended `MOVEA.L/LEA` bus-address forms retain conditional MCU24 *MAY* source evidence, while noncanonical raw negative spellings fail closed. `HardwareVbrRelocationEvidence` retains the full 32-bit observed source word and classifies values outside MCU24 instead of scanning an aliased VBR table. The independent `HardwareDurableFunctionStages` replay now uses the very same bounded source-width helper and checks invalid/valid mixed MOVEC, indexed STORE, high verified CALL return and source-checkpoint substitution before accepting a completed disk stage. Disk SHA remains a corruption check, not authenticity or authorization.

**Acceptance boundary:** GA-01/02/11/12 remain **PARTIAL**. All findings are source/static hypotheses; real synthetic Ghidra/CI is not MCU execution, latched SIMCR MM, active VBR/ISR, physical CS mapping, manual GUI PASS or Supervisor formal PASS. No ECU411 firmware, production Ghidra Program, local Wyse/Precision, Supervisor timers/workers or private material was used.

## GA-15 — 2026-11-27: bounded iteration-history source loss MERGED (#393)

**[PR #393](https://github.com/bogkom/GhidrAssist/pull/393) MERGED:** exact tested HEAD `3c6d9e2f8cc874c8ef85494c4eac079c683af82b`; **8/8 GitHub Actions SUCCESS**, squash `dee080a38fdf6aa2dd9c0b0354995a9a8c18284b`. Java21 bounded findings/registry regressions, complete Java25 Ghidra 12.1.4 PUBLIC extension and actual isolated synthetic Ghidra CodeBrowser/Automation/ReAct CI passed.

Previously `FindingsCache.addIterationSummary` silently truncated overlong or malformed UTF-16 model summaries and evicted history after 100 retained iterations, while a successful Agentic run with all findings retained could still report `complete=true`. The cache now copies only a bounded source prefix, marks malformed/truncated/evicted history as source-incomplete, invalidates stale findings-page revisions, labels the incomplete iteration history in output, and clears these receipts only for a fresh run. Deterministic tests prove normal short summaries remain complete, dropped/malformed summaries cannot be certified by terminal `SUCCESS`, version-pinned pagination refuses stale pages, and history numbering survives its finite ring budget. This is retained source completeness, not correctness of model conclusions.

**Acceptance boundary:** GA-15 remains **PARTIAL**, not a formal statement about all Agentic execution, human acceptance or model truthfulness. No run was granted Apply permissions; source/CI/synthetic-Ghidra witnesses are distinct from manual GUI or Supervisor PASS.

## GA-12 — 2026-11-27: opt-in durable checkpoint local-writer boundary MERGED (#391)

**PR #391 MERGED:** exact tested head `2dc75aa99ff61082dd3b3f8315035616043ca221`; **31/31 GitHub Actions SUCCESS**, squash `2576aa1d25dcb5ccac4a4618fbcffaf059ca074f` (Java21 POSIX regression, complete Java25 Ghidra 12.1.4 PUBLIC extension, genuine isolated synthetic Ghidra headless/restart). `HardwareDurableStageStore` checks POSIX file/directory permissions when the optional disk checkpoint feature is configured. A group- or world-writable directory, or previously stored file writable by another local account, cannot be trusted merely because a SHA-256 digest matches: the hash is unkeyed and only detects accidental corruption. `save` fails closed before any temp/rename; `load` returns a cache miss so Analyze may compute from the live Program. Owner-only and ordinary non-writable shared-read paths preserve prior behavior; unsupported non-POSIX metadata is not misclassified as POSIX. No checkpoint format changes, no disk writes outside explicit opt-in, no change to the Ghidra Program. Java21 regressions verify refuse/save/load and recovery after restoring permissions. Required official Ghidra 12.1.4 PUBLIC Java25 extension and isolated synthetic Ghidra CI passed on the exact HEAD. GA-12 remains PARTIAL, and SHA/checksums are **not** actor authentication.

## GA-15/04 — 2026-11-27: canonical CS table provenance validation MERGED (#390)

**PR #390 MERGED:** exact tested head `8eef9bc98a5784d25a56d228acfd209bc2dd0051`; **29/29 GitHub Actions SUCCESS**, squash `921aa5a4be60fd5d1a855ef0de41e1fa89634476` (Java21 source regressions, full Java25 Ghidra 12.1.4 PUBLIC extension, real isolated synthetic Ghidra). A source-scoped CSBOOT/CS0–CS10 table in the local RAG context must now be internally consistent with the same 12-row `ChipSelectTable` decoder used by Analyze. `HardwareContextSelector` validates every decoded row by reconstructing independent CSBAR/CSOR words and shared CSPAR0/1 from exactly one source, refuses conflicting shared pins, mismatched declared known-word counts, counterfeit address windows and impossible assertion/status values, and compares all twelve rows against a canonical re-render. A forged but syntactically complete table becomes UNKNOWN, never a trustworthy AI source; other valid source tables remain selectable. Known whole-word values from multiple PC/MM contexts are never merged; the report remains untrusted data, not executable ECU state.

Java21 deterministic negative and positive regressions are added to `HardwareContextSelectorSelfTest`. Required gates passed on the exact source SHA: Java21 source-only, full Ghidra 12.1.4 PUBLIC/Java25 extension and relevant real synthetic Ghidra CI; review and merge completed. This is a safety improvement to retained GA-04 static capabilities, not retroactive revocation of formal GA-04 DONE and not proof of physical hardware. No original firmware, local Wyse/Precision, Supervisor or user Program used.

## GA-07/09 — formalny odbiór zakresu GUI/raport/API DONE (2026-11-27)

**GA-07 i GA-09: DONE wyłącznie według jawnych kryteriów odbioru** z historycznej sekcji `GA-07 / GA-09 — pakiet odbiorowy: spójny report, MMIO GUI i Automation API (2026-11-06)`. Zakończono i scalono wszystkie wymienione bramki Java 21, Java 25 Ghidra 12.1.4 PUBLIC, rzeczywistej *syntetycznej* Ghidry CodeBrowser/Xvfb, finalnych SHA i ograniczeń. Historyczne nagłówki PARTIAL i kandydackie wyniki pozostają niezmienione i dotyczą **wcześniejszych dat**, nie obecnego stanu.

**GA-07 — macierz przyjętych kryteriów:**

- Kanoniczny **trójczęściowy Overview** (inicjalizacja, historia zapisów, chip select), odrębne 12 wierszy wyłącznie *pokrycia źródeł* CSBAR/CSOR/CSPAR, z etykietą `0/0` i `UNKNOWN`, nie aktywna konfiguracja. `HardwareReportOverviewSelfTest` sprawdza porządek, liczniki, odrębność i niedziedziczenie MC68332 przez CPU32.
- Wspólny `HardwareReportOverview.combine(overview,details)` wymaga trzech **unikatowych, dokładnych** nagłówków, kolejności i niepustych Full Evidence. Scalony [PR #374](https://github.com/bogkom/GhidrAssist/pull/374): testowany HEAD `033371789c94efd4e39b05ef2cf40328d6cc29f2`, **27/27 Actions SUCCESS**, squash `df45a824a901fecd77e5e2ef57f969845cc1f379`. Brak fragmentu, duplikat i fałszywy nagłówek blokują publikację, nie są po cichu normalizowane.
- `HardwareAnalysisTab.exportMarkdown` sprawdza `currentScan()` także **po modalnym** wyborze pliku i potwierdzeniu nadpisania; `currentScan` obejmuje exact Program identity, profil, rewizję importu, język oraz stage epoch. Przegląd kodu potwierdzony; nie jest to twierdzenie o nieodbytym niezależnym manualnym klikaniu każdego dialogu.
- Rzeczywisty syntetyczny CodeBrowser potwierdza byte-identity widocznego Overview i Full Evidence do `latestMarkdown`, zapisywanego w eksporcie i podawanego do bieżącego cache AI/RAG. Scalony [PR #376](https://github.com/bogkom/GhidrAssist/pull/376): dokładny HEAD `f071d1856f6695fc22adcefd39d5a582fdcf7c30`, **5/5 SUCCESS**, squash `8088e276a352a0be44846c4699d28f38ac53bb21`; 3 formaty manifestu, UTF-8 SHA-256, rewizja/generacja, kompletna paginacja i odmowa stale/unpinned cursor są weryfikowane na tym samym syntetycznym Program.
- Dołączenie SIMCR/SYNCR z identyfikowalnymi, lecz niezaufanymi lokalnymi PDF-page claims do skupionego RAG (MC68332UM Motorola 1995), a następnie źródłowej tabeli CSBOOT/CS0–CS10, przeszło rzeczywistą Ghidrę/Xvfb. [PR #383](https://github.com/bogkom/GhidrAssist/pull/383) HEAD `be3d790830e877126b031d941c00f265c7b3cb84`, **4/4 SUCCESS**, squash `14e8d79e3d220d51100ab116fef5fd0a7951e0ad`; [PR #385](https://github.com/bogkom/GhidrAssist/pull/385) HEAD `9a9898c369afd54f11504e211f31f385113280e7`, **33/33 SUCCESS**, squash `5c83393ebc58eb16b31521a96cfc850b46a09753`. `HardwareEvidenceCache.enrich` rewaliduje rewizję Program przy wydaniu treści.

**GA-09 — macierz przyjętych kryteriów:**

- `HardwareMmioExplorer.rows/filter/page` daje tę samą deterministyczną kolejność, filtr niezależny od wielkości liter i sumę dopasowań co Swing i `HardwareAnalysisTab.automationMmioRows`. `HardwareMmioExplorerSelfTest` obejmuje rzeczywiste i puste źródła, limit 1..200, nieprawidłowe parametry, stronę za końcem, zero pominiętego licznika i immutability; dostęp nadal jest tylko odczytowy.
- `HardwareAnalysisTab.showMmioExplorer` przy Go To Listing używa `convertRowIndexToModel` i `currentScan`; odmawia po zmianie Program/revision. Test real CodeBrowser odrzuca stare nawigacje po program switch, porównuje filtrowany Swing row z paginowanym API i faktycznym Listing.
- **Dodatkowy brakujący dowód sortowania wielu wierszy**: scalony [PR #387](https://github.com/bogkom/GhidrAssist/pull/387), HEAD `4e8369db1cc291c9f5b5466946a21385192af7e9`, **4/4 GitHub Actions SUCCESS**, squash `6088c118d9624b9f32942b34a14d09cba3ec2ca6`. W prawdziwej syntetycznej Ghidrze CPU32 / Xvfb CodeBrowser co najmniej 2 rekordy źródłowego MMIO, malejące sortowanie PC, `convertRowIndexToModel(0)>0`, kliknięcie realnego Go To Listing i asercja właściwego **niepierwszego** adresu. Python runner wymaga markera `ga09_sorted_view_model_goto_verified`; pozostałe scenariusze stale Program/MMIO API/Review/Undo zaliczone.
- Pełna Java25 kompilacja rozszerzenia Ghidra 12.1.4 PUBLIC i odrębne Xvfb, Automation API, Review/Copy oraz ReAct guard workflow dla PR #387 **4/4 SUCCESS na dokładnym HEAD**. Wspólne źródło nie zostaje odtworzone z historycznych, niezweryfikowanych GUI ACK.

**Granice formalnego DONE:** zakres GA-07/09 jest statyczny, źródłowy, izolowany i odczytowy. Ani realne *syntetyczne* Xvfb/CodeBrowser CI, ani Automation API PASS nie są niezależną manualną obserwacją GUI lub formalnym Supervisorem. Nie dowodzą wykonania firmware ECU411, aktywnego MM/CS/VBR/ISR ani fizycznego MCU. Żadne działanie nie modyfikuje oryginalnego firmware, produkcyjnego Program, profili użytkownika ani sekretów. **GA-01/02/03/05/06/08/10/11/12/13/14/15/16/17/18 pozostają przy własnych PARTIAL/odłożonych kryteriach**, bez automatycznej promocji do DONE. Dalsze rozszerzenia GUI i analizy są odrębnym backlogiem, nie cofają przyjętego zakresu GA-07/09.

## GA-04 — formalny odbiór zakresu statycznego DONE (2026-11-27)

**GA-04: DONE w dokładnie określonym kryterium statycznej tabeli chip-select MC68332** z sekcji „GA-04 / GA-07 — pakiet odbiorowy: kompletna tabela źródłowa CS” poniżej. To nie jest ogłoszenie GA-07/18 jako DONE ani dowód fizycznej konfiguracji ECU411. Wcześniejsze checkpointy #381/#383 z etykietą PARTIAL odzwierciedlały stan **przed** domknięciem bezpośredniego CodeBrowser/RAG w #385; historyczne wyniki nie są nadpisywane.

**Macierz kryteriów i pochodzenie:**

- **Jawny wybór urządzenia:** `ChipSelectTable.markdown(observed,false)` nie dekoduje zakresów MC68332 dla generycznego CPU32. Rzeczywisty CodeBrowser zaznacza profil MC68332; `ChipSelectTableSelfTest` sprawdza tę negatywną granicę.
- **Wszystkie 12 selektów:** `ChipSelectTable` generuje osobne CSBOOT/CS0–CS10 z kolumnami START/END/SIZE, CSBAR, CSOR, współdzielonym CSPAR0/1 i stanem warunkowym lub `UNKNOWN`. `HardwareReportOverview` zachowuje osobną, niezależną tabelę liczebności źródłowych zapisów zamiast aktywnej konfiguracji.
- **Niepewność i integralność słów:** brak CSBAR nie tworzy okna; brak CSOR/CSPAR pozostaje `PARTIAL/UNKNOWN`, same CSPAR nie tworzą mapy, rozbieżne literały CSBAR po `HardwareStaticWordConsensus` pozostawiają wiersze UNKNOWN; źródła mają granicę pełnego 16-bitowego słowa (0..0xFFFF). Java21 `ChipSelectTableSelfTest` i wywołania `HardwareDataflow` weryfikują guardy.
- **Pochodzenie jednego źródła:** scalony [PR #381](https://github.com/bogkom/GhidrAssist/pull/381) wprowadził wyłącznie pojedyncze, funkcjolokalne, post-instruction CFG snapshots, jedną bankową interpretację MM0 albo MM1, z ograniczeniem ośmiu tablic i licznikami pominięć. **HEAD `5e3868e1289a21d45e51c5cedcbca1271c475703`, 76/76 GitHub Actions SUCCESS; squash `c51bc1f1a46f8cef54009c5328a2fd4df71a2d6e`.**
- **Rzeczywiste GUI i eksport:** scalony [PR #383](https://github.com/bogkom/GhidrAssist/pull/383) sprawdził w syntetycznej Ghidrze 12.1.4 PUBLIC / Xvfb / CodeBrowser instrukcję `MOVE.W #$F803,($00FFFA4C).L` na `0x000050`, tabelę 12/12, CS0 `0xF80000..0xF8FFFF` (64 KiB), nieznane CSOR/CSPAR, spójność Full Evidence i Markdown. **HEAD `be3d790830e877126b031d941c00f265c7b3cb84`, 4/4 SUCCESS; squash `14e8d79e3d220d51100ab116fef5fd0a7951e0ad`.**
- **Pełne 12 wierszy w ukierunkowanym RAG:** scalony [PR #385](https://github.com/bogkom/GhidrAssist/pull/385) naprawił szybkie wyjście po instrukcjach CSBAR/CSOR, dołączył pojedynczy kanoniczny PC/MM source table do kontekstu RAG, oznaczył liczby wierszy i innych kontekstów pominiętych przez budżet, a rzeczywisty CodeBrowser potwierdził `HardwareEvidenceCache.enrich()` dla `#hardware CSBAR0` w tej samej rewizji. **HEAD `9a9898c369afd54f11504e211f31f385113280e7`, 33/33 SUCCESS; squash `5c83393ebc58eb16b31521a96cfc850b46a09753`.** Java21, pełna kompilacja Java25 i rzeczywista izolowana syntetyczna Ghidra / Automation API zaliczone na końcowym SHA.

**Granica formalnego DONE:** dotyczy wyłącznie statycznego, jawnie wybranego MC68332 dekodowania **hipotetycznych** CSBOOT/CS0–CS10 oraz przekazywania dowodów źródłowych. Nie dowodzi wykonania zapisów, aktywnej blokady SIMCR MM, uruchomienia pinów CS, faktycznej fizycznej mapy pamięci, aktywnego VBR/ISR ani autorstwa działań. Wynik rzeczywistego syntetycznego GUI CI nie jest niezależnym manualnym GUI PASS ani formalnym Supervisorem. **GA-07/18 oraz inne niedomknięte GA pozostają PARTIAL** według własnych kryteriów. Nie uruchomiono Wyse/Precision, Supervisora, workerów ani lokalnego firmware użytkownika.

## GA-04/07/18 — 2026-11-27: direct real CodeBrowser 12-select CS table witness (#383)

**PR #383 MERGED:** final exact source head `be3d790830e877126b031d941c00f265c7b3cb84`, **4/4 GitHub Actions SUCCESS**, squash `14e8d79e3d220d51100ab116fef5fd0a7951e0ad`. Real isolated Ghidra 12.1.4 PUBLIC Xvfb/Swing CodeBrowser decoded a concrete disposable CPU32/68000 `MOVE.W #$F803,($00FFFA4C).L; RTS` into function `FUN_00000050`. Under explicit MC68332 selection the visible Full Evidence includes one source-scoped MM1 post-instruction table with **exactly 12 distinct rows**, CS0 conditional `0xF80000–0xF8FFFF` (64 KiB) and original CSBAR0 word `0xF803`, while unknown CSOR0, CSPAR0 and unobserved CS10 are UNKNOWN. Test asserts the table in the same exported Markdown and the existing revision/generation-bound multi-format API manifest/page parity; the runner requires marker `ga04_real_cs_table_source_verified`. Actual CodeBrowser Xvfb, ReAct terminal guards, review-copy and Automation API/CLI all passed on exact HEAD. No production source logic changed in #383; the feature was integrated in #381.

**Acceptance distinction:** this satisfies the specific previously missing **synthetic CodeBrowser evidence** for function-scoped CS-table presentation; it is not an executed firmware or physical CS map, not proof of latched SIMCR MM, not independent human visual review / formal Supervisor GUI PASS, and not assurance the context-limited RAG selector includes all 12 rows for every query. Original ECU411 and production Ghidra were untouched. **GA-04/07/18 remain PARTIAL** until remaining roadmap criteria are met. Next product work should prioritize explicit focused CS-table RAG context coverage, independent presentation acceptance and other incomplete GA tracks.

## GA-01/02/03/04/07/11/12 — 2026-11-27: source and conditional-CS integration checkpoint (#379–381)

- **PR #379 MERGED:** final exact head `72d7bcc46ed74ef981c6593cedcc7afb1d77bf99`, **74/74 GitHub Actions SUCCESS**, squash `b028d8da55764ac3887b0fffea16398d2381ba14`. Java21 source regressions, complete Java25 Ghidra 12.1.4 PUBLIC extension and real isolated synthetic Ghidra verified 50,000-node, 200,000-total-edge and 50,000-STORE input limits, source identity checks, safe per-function UNKNOWN reporting and cross-CALL source-register/STORE-kind provenance integrity. One Maven Central HTTP 429 pre-test infrastructure failure was selectively rerun and passed. GA-02/03/12 **PARTIAL**.
- **PR #380 MERGED:** final exact head `9d615f4eb6e8c9189ab96cf866330b424bfe533b`, **28/28 GitHub Actions SUCCESS**, squash `85aa8bd03d1fc925f04c09cae730e19806f9f89c`. Java21 RESET/vector graph regressions, complete Java25 extension and real synthetic headless Ghidra verified bounded total CALL edges and independent re-traversal of function inventory before accepting public STORE/MOVEC-to-VBR witness paths. Forged/disconnected source chains are rejected. GA-01/11 **PARTIAL**.
- **PR #381 MERGED:** final exact head `5e3868e1289a21d45e51c5cedcbca1271c475703`, **76/76 GitHub Actions SUCCESS**, squash `c51bc1f1a46f8cef54009c5328a2fd4df71a2d6e`. Existing twelve-row MC68332 ChipSelectTable is now displayed in Full Evidence for up to eight explicitly labeled, function-local, single-instruction CFG post-state sources. Per-source MM0/MM1 words remain isolated, unknown addresses and omitted contexts are marked, source ranking cannot assert execution order; Java21 CS table regressions and complete Java25 / isolated synthetic Ghidra CI passed. The previously missing direct synthetic CodeBrowser 12-row CSBAR source assertion is satisfied by later merged PR #383 (4/4 exact-head GUI CI PASS); independent host/manual visual acceptance, focused RAG table delivery and remaining GA-04/07 roadmap conditions are not automatically satisfied. GA-04/07 **PARTIAL**.

No original ECU411 firmware, production Ghidra Program, Wyse/Precision, Supervisor or native Codex workers were used. These are source and GitHub CI witnesses, **not** active MC68332 SIMCR MM, executed RESET, selected VBR/ISR or physical CS bus mapping. Remaining acceptance should prioritize (a) independent GUI/manual GA-04 acceptance and focused CS-table RAG extraction after the verified synthetic CodeBrowser witness, (b) indirect MMIO/RESET/VBR source completeness and unknown aliases, (c) durable GA-12 resumed stage/revision evidence and remaining GA-01–18 criteria. No area is marked DONE based on compilation alone.

## GA-12/15/18 — 2026-11-27: exact-run Agentic completion and single-use cache acceptance (#377)

**PR #377 MERGED:** final exact head `91fd9717bff7f616373cf1ca5263bbf9e5ffa2cd`, **47/47 GitHub Actions SUCCESS**; squash into master `27142b3348936342541d464cbceb6313f4e0198f`. Earlier candidate `3f70a8131ed3bee54f09322edef269358e5348a6` does not substitute for final CI. The Java21 registry source regression, complete Java25 Ghidra 12.1.4 PUBLIC extension, real isolated synthetic Ghidra Program Agentic mode and CodeBrowser/Automation CI all passed at the final head. A Maven Central HTTP 429 caused one pre-test infrastructure failure; that **specific failed job** was rerun and passed without re-executing completed jobs.

Production ReAct terminal callbacks carry an exact opaque run token. Registry finish requires matching Program owner identity, FindingsCache identity, token, and still-RUNNING state. Mutable findings caches are strictly single-use per registry, including across invalidate and equal-but-different Program owners, with weak-key bookkeeping. Deterministic regressions verify stale/unknown/null tokens, rejected cache reuse before cancellation, independent owner pages, and valid completion. The actual Ghidra 12.1.4 synthetic Program test asserts refused old-generation writes, accepted replacement token and unchanged Program modification number. This is **source/CI evidence only**, not model correctness, executed firmware, supervisor attestation or independent host GUI visual review. GA-12/15/18 remain **PARTIAL** pending full roadmap criteria.

## GA-01/02/03/07/12/13/18 — 2026-11-27: validated CFG and startup publication checkpoint

- **PR #373 MERGED:** exact tested head `39923bc1a42786a444012a5ce866babf854f2c65`, 27/27 GitHub Actions SUCCESS, squash `edb7e4e526222ebd0e15dc8baa109dfd8ace402c`. Function-entry-anchored static MMIO CFG write paths refuse foreign and orphaned source sites, and untrusted report labels are bounded. No runtime path inferred.
- **PR #374 MERGED:** exact tested head `033371789c94efd4e39b05ef2cf40328d6cc29f2`, 27/27 SUCCESS, squash `df45a824a901fecd77e5e2ef57f969845cc1f379`. GUI/export/RAG Overview requires complete unique headings in canonical order before publication.
- **PR #375 MERGED:** exact tested head `4c78ed0e588254ed6411d7f24f9275ee0e9e9e15`, 28/28 SUCCESS, squash `4152b9047c2d28366c1a3efeb628f037d23a3ea1`. Java21 source regressions, full Java25 extension and genuine isolated Ghidra verify bounded source intake, preserved raw labels, safe Markdown and omitted-literal counts.
- **PR #376 MERGED:** original head `48c1a550bbc50c89f6cbe225153a7a74b3c8206a` (4/4 SUCCESS), integrated exact head `f071d1856f6695fc22adcefd39d5a582fdcf7c30` (5/5 SUCCESS), squash `8088e276a352a0be44846c4699d28f38ac53bb21`. Real isolated Ghidra 12.1.4 CodeBrowser/Xvfb verifies Automation API revision/generation manifest and exact reconstruction of three paginated report formats against Swing/export/RAG evidence. This is a synthetic GUI CI PASS, not manual visual acceptance or Supervisor PASS.

These source and GUI witnesses use disposable synthetic Ghidra 12.1.4 PUBLIC only. No ECU411 firmware, production Program, Wyse/Precision, Supervisor, native Codex Goal or private data was touched. GA-01/02/03/07/12/13/18 remain **PARTIAL** pending their remaining roadmap acceptance criteria. Instruction presence is not execution; MM latch, active VBR/ISR and physical CS wiring remain UNKNOWN.

## GA-11 — 2026-11-27: bounded static vector symbol presentation merged (#365)

- **PR #365 MERGED**: source head `aedb2edb86289f80f5a82b6288d1288297ec631d`; squash merge `278a473cb941783b03bca960d363ae37d8bbc53e`; **28/28 exact-head GitHub Actions SUCCESS**. Java 21 vector evidence regression, complete Java 25 extension build and actual isolated synthetic Ghidra 12.1.4 PUBLIC were verified, including [headless GA-11 run 45938379309](https://github.com/bogkom/GhidrAssist/actions/runs/45938379309) and [Hardware Analysis run 45938379184](https://github.com/bogkom/GhidrAssist/actions/runs/45938379184).
- Report formatting bounds untrusted Ghidra handler names to 256 Unicode code points, escaping markup and annotating abbreviations; 100,000-character and 64-row adversarial regressions retain full raw source names, original classifications and counters without oversized table output. No runtime VBR/ISR, physical MCU decode or executable firmware path is proven. **GA-11 remains PARTIAL** until the remaining roadmap acceptance conditions are met.

## GA-02/03 / GA-12 — 2026-11-25: verified source-cycle and cache-owner isolation (PR #355, #356)

- **PR #355 MERGED:** exact source head `8c3fc13220c3c457dce152da0a8b6a2cdc70796b`, 27/27 GitHub Actions SUCCESS (Java 21, Java 25 complete extension, genuine synthetic Ghidra); squash `208d28e4eb1610e769e1d7276ad1a6a05678da3c`. One-hop CALL/STORE PCs must lie at or after their function entries; source-only self-recursive CALL and two-hop outer/bridge/outer cycles cannot generate MMIO Candidate rows. GA-02/03 still PARTIAL.
- **PR #356 MERGED:** exact source head `ed3ec51a2509f96989cb100f934adccdcb57857d`, 32/32 GitHub Actions SUCCESS (Java 21 exact-owner safety, Java 25 complete extension, three real disposable Ghidra headless JVMs with durable CFG reopen and V2 JSR/MOVEC restoration); squash `0cc9facd383e1e2c7a8888b0ded998505ac08aa9`. Completed CFG report and clear/disk tombstone now belong to an exact, weakly referenced Program identity, not a value-equal Program. GA-12 still PARTIAL.
- **PR #357 CANDIDATE:** per-function completed CFG stages still used equals()-keyed WeakHashMap and could evict another Program owner's results. Source and Java21 positive/negative tests plus four Java21 workflow dependency updates are on `ga12-function-stage-exact-owner-20261125`; this is **NOT PASS** pending exact-head CI, full Java 25 Ghidra 12.1.4 build, isolated synthetic Ghidra and review. Never treat a PR head or source tests alone as formal GA-12 acceptance.

All claims above are synthetic/static and do not imply firmware execution, active SIMCR/MM, active VBR/ISR, physical CS decoding, or permission to Apply. No ECU411 original, production Ghidra project, local Wyse/Precision or Supervisor used.

## GA-08 — 2026-11-24: pointer-variable Review GUI acceptance merged (PR #353)

PR #353 is **MERGED**. Exact tested head: `4e1bb838288084d84194c2c9c937bb414da07379`; squash merge: `8b7a81117bbc2145c685aef6b1efd6492c17cadd`. The new disposable synthetic CodeBrowser/Xvfb regression exercised the actual typed pointer parameter/local Review table: both candidates began unchecked, Cancel left names and Program revision unchanged, explicit approval renamed only the selected local, and native Undo/Redo reverted/restored both name and same-transaction receipt. The full extension build and GUI harness passed in [GA-09 run 45404095486](https://github.com/bogkom/GhidrAssist/actions/runs/45404095486). Related exact-head workflows also passed: [GA-15/18 JSON-RPC + CLI 45404095391](https://github.com/bogkom/GhidrAssist/actions/runs/45404095391), [ReAct cancellation/switch/delayed callback 45404095537](https://github.com/bogkom/GhidrAssist/actions/runs/45404095537), and [GA-18 isolated review-copy 45404095689](https://github.com/bogkom/GhidrAssist/actions/runs/45404095689). Local CodeBrowser harness protocol suite: 47/47 PASS.

This closes the distinct pointer-variable Review GUI evidence gap for this path; **GA-08 remains PARTIAL** pending its other roadmap criteria and broader acceptance. No original firmware, production project, Wyse/Precision computer or Supervisor was used.

## GA-08 / GA-02/03 — 2026-11-24: atomic Review/Apply and source-boundary checks integrated

PR #349 is **MERGED**. Its exact tested head `079711d2906e46d47555a325fbe5d4cd69086f5f` passed 39/39 GitHub Actions checks; merge commit: `a27f0c1fe44cb77c306d7e1449c01b4a909d22e9`. CodeBrowser/Xvfb run [45360811940](https://github.com/bogkom/GhidrAssist/actions/runs/45360811940) passed real Swing Review, Cancel, Apply, Undo and Redo on a disposable synthetic project. This completes the atomic Apply package's GUI gate, not all GA-08 acceptance or any physical MCU claim.

PR #351 is also **MERGED**. At exact head `86804ab3c4cdef5dd3d442cdb4c438d8014efd77`, 26/26 GitHub Actions workflow runs passed, including Java 21 two-hop source regressions, full extension build and genuine synthetic Ghidra tests. Merge commit: `5095f38fe1dc19a7904b10e461554a254c43a35b`. `HardwareTwoHopRegisterFlow.Candidate` now rejects outer CALL, nested CALL and leaf STORE PCs before their respective function entries. The two-hop report remains a bounded source-only MAY analysis; it does not claim execution. GA-08 and GA-02/03 remain PARTIAL.

No firmware, production project, Wyse/Precision computer or Supervisor was used.

## GA-08 — 2026-11-23: explicit disposable VBR memory cleanup (PR #349)

[Hardware Analysis 45254421199](https://github.com/bogkom/GhidrAssist/actions/runs/45254421199) on SHA `7130f5ba6e012431e008b2bc92e30d4f51b34395` passed the Java 21 source gate and Java 25 full extension build, plus earlier genuine CPU32 Apply/rollback markers, but failed at `GA08VerifyVbrTypeCollision.java:108` because a temporary uninitialized VBR memory block remained after `endTransaction(false)`. The isolated fixture now verifies exact block name, start and size and explicitly removes **only** `GA08_TEMP_VBR` within its open transaction before rollback, then checks absence after rollback. A Java 21 source regression requires this bounded cleanup ordering. Commits `5d7d7e23`, `8e55c87f`. **Candidate until exact-head CI**: no new VBR runtime PASS, Swing Review/Apply/Undo/Redo witness, independent review or integration. GA-08 PARTIAL; no production project or physical MCU evidence.

## GA-08 — 2026-11-23: repair disposable VBR fixture cleanup (PR #349)

[Hardware Analysis run 45244903871](https://github.com/bogkom/GhidrAssist/actions/runs/45244903871) at SHA `d2733f3556a7b7a40b54d7258df31316f1f09d55` confirmed Java 21 source regression and Java 25 full extension build PASS, then failed in genuine disposable CPU32 Ghidra at `GA08VerifyVbrTypeCollision.java:75`: the temporary DataTypeManager entry survived `endTransaction(false)`. Earlier production Apply/rollback witnesses in the same job passed. The fixture now explicitly removes only its known temporary VBR type after each rollback, with a post-cleanup absence assertion, rather than relying on Program transaction rollback to remove a DataTypeManager entry. Commit `1fdd5734e112106aaf7aa065cfa365d4c157a972`. **Candidate until exact-head CI**; do not count this as a runtime PASS or independent GUI acceptance. GA-08 remains PARTIAL.

## GA-08 — 2026-11-23: executable VBR type-collision Review/Apply witness (PR #349)

Candidate package on existing branch adds `GA08VerifyVbrTypeCollision.java` to the genuine disposable CPU32 production-JAR headless run. The witness creates a same-name four-byte user VBR type, requires Review BLOCKED and atomic Apply refusal without memory mutation, rolls the temporary type back, then creates a compatible 256-DWORD structure and a temporary 1024-byte mapped region and requires Review MANUAL_REVIEW (never automatic acceptance). Both temporary transactions must roll back; CI requires the explicit `GA08 VBR TYPE COLLISION RUNTIME PASS: blocked=1 compatible_review=1 rollback=2` marker. The Java 21 source gate verifies that the actual runtime script is wired into the Java 25 Ghidra workflow. Commits: `d1cdbdc8`, `3339ab98`, `03c425ec`, `4a1021a5`. **Candidate only:** no verified exact-head Java 21, Java 25, disposable Ghidra execution or Swing GUI PASS at the documentation checkpoint. Independent review and merge remain blocked; GA-08 PARTIAL. VBR is a static candidate, not proof of active ISR.

## GA-08 — 2026-11-23: read-only VBR type-collision parity (PR #349)

Production Review preflight now resolves the existing `/GhidrAssist/Hardware/CPU32_VBR_256_VECTORS` type without mutating the data-type manager and refuses incompatible byte length or component count, matching the defensive `KEEP_HANDLER` check in Apply. A Java 21 source contract asserts this Review/Apply parity. Commits: `2a1e5f15b07952fe1fd6e3ad8d02ca34653abf0a`, `d6e6861ffceea2f57e078cf97bb95a68f9ea9f21`. **Candidate only**: no verified Java 21 execution, Java 25 build, isolated Ghidra type-collision positive/negative witness or real Swing Review/Apply/Undo/Redo at this SHA. Independent review and integration remain blocked; GA-08 PARTIAL. VBR evidence is static and does not prove an active ISR.

## GA-08 — 2026-11-23: VBR existing data-type collision guard (PR #349)

Candidate at commit `ef77515a5d1c08127360997c5e6e59d9dbcf1576`: the production VBR writer now checks the resolved data type after Ghidra's `KEEP_HANDLER` lookup. A pre-existing same-name structure with incompatible byte length or component count is refused rather than silently written into the reviewed vector span. This is an additional safeguard for user-owned data types, not proof of runtime VBR/ISR. **No Java 21/25 or genuine isolated Ghidra PASS for this new SHA yet.** Still requires executable positive/negative regression for conflicting data types, real Swing Review/Apply/Undo/Redo, independent review and integration. GA-08 remains PARTIAL.

## GA-08 — 2026-11-23: exact-head Java 21/25 and disposable Ghidra verification (PR #349)

At exact SHA `0f4de69584ce40f5fb17668ae49c38f886f16fa8`, [Hardware Analysis 45121044516](https://github.com/bogkom/GhidrAssist/actions/runs/45121044516) completed SUCCESS. The job explicitly reports SUCCESS for Java 21 GA-08 source regression, Java 25 full Ghidra 12.1.4 extension build, genuine disposable CPU32 production Apply/rollback, and independent persistence/reopen checks. This confirms the corrected full-length VBR overlap fixture passed the configured CI gate, but the job-level result alone is not a separate line-by-line assertion transcript. [GA-18 package B 45121044604](https://github.com/bogkom/GhidrAssist/actions/runs/45121044604) also completed SUCCESS at the same SHA. Neither workflow proves real Swing Review/Apply/Undo/Redo, independent review, or physical MCU behavior. GA-08 remains PARTIAL / PR Draft; merge blocked pending those gates and dependency review.

## GA-08 — 2026-11-23: repair Java 21 VBR collision gate (PR #349)

[Hardware Analysis 45115302262](https://github.com/bogkom/GhidrAssist/actions/runs/45115302262) failed at exact SHA `0b3cd3ae3459fc32bf94755249a54b665416d891` in the Java 21 source contract, before the Java 25 build or disposable Ghidra processes. The test still required `GA08_VECTOR_CONTAINED`, removed when the executable fixture was corrected to three full-size VBR hypotheses. The source gate now requires both aligned forward/backward partial overlaps, duplicate, and full-length geometry, and explicitly rejects the obsolete contained marker. **Candidate until exact-head CI; no new PASS.** Swing Review/Apply/Undo/Redo, independent review, and integration remain outstanding; GA-08 PARTIAL.

## GA-08 — 2026-11-23: correct executable VBR overlap witness (PR #349)

At exact SHA `ed9b0b0fa57e3e7cae462c54b95176638bdeba8c`, [Hardware Analysis 45109536600](https://github.com/bogkom/GhidrAssist/actions/runs/45109536600) failed in genuine disposable CPU32 Ghidra after successful MEMORY (6), REGISTER (8), REGISTER/VBR (2), and malformed VBR (4) refusal markers. The VBR/VBR witness erroneously constructed 2-byte and 1-byte competing rows, now correctly rejected by the earlier 1024-byte geometry guard; its expectation of the later overlap error was unreachable. Corrected the witness to use three valid 1024-byte aligned alternatives: duplicate, +4-byte and -4-byte partial overlap, each in both approval orders, preserving pre-mutation inventory/content checks. [GA-12 45109536357](https://github.com/bogkom/GhidrAssist/actions/runs/45109536357) independently failed at Gradle dependency resolution due to Maven Central HTTP 429; this is not a product-test failure. **Candidate only until new exact-head Actions and isolated Ghidra succeed**. Swing Review/Apply/Undo/Redo and independent review remain missing; GA-08 PARTIAL and PR Draft. Static VBR hypothesis is not proof of active ISR.

## GA-08 — 2026-11-23: VBR Review geometry fail-closed candidate (PR #349)

Production Apply now rejects malformed VBR_STRUCTURE rows (anything other than an aligned 1024-byte/256-vector span) before any MEMORY mutation. This closes a write-boundary mismatch: the prior VBR preflight checked the row's supplied length while the writer always emitted 256 DWORD vectors. The disposable production-JAR witness checks four invalid geometries (1, 1023, 1025 bytes and a two-byte misaligned 1024-byte row), each with a preceding MEMORY approval, unchanged complete memory inventory and initialized-byte/symbol fingerprint. Java 21 source contract and Hardware Analysis Actions now require the dedicated runtime marker. **Candidate only, no PASS until exact-head CI**; Swing Review/Apply/Undo/Redo, independent review and integration still outstanding. GA-08 PARTIAL. VBR remains a static hypothesis, not active ISR proof.

## GA-08 — 2026-11-22: cross-kind REGISTER/VBR collision candidate (PR #349)

Atomic Apply now refuses a Review batch containing a REGISTER whose byte span overlaps an approved VBR_STRUCTURE, before any MEMORY creation. The genuine disposable Ghidra witness covers both selection orders and requires unchanged complete memory inventory, initialized bytes and symbols. Java 21 source contract and Java 25 headless Actions marker require two runtime refusals. Candidate only: no PASS until exact-head CI. Real Swing Review/Apply/Undo/Redo, independent review and merge remain outstanding; GA-08 PARTIAL. A static VBR candidate is not proof of an active ISR table.

## GA-08 — 2026-11-22: REGISTER containment coverage (PR #349)

Candidate extends the real disposable Ghidra production-Apply negative witness from four to eight REGISTER overlap refusals: duplicate, partial intersection, contained one-byte span and containing four-byte span, each in both Review approval orders. Every refusal must preserve the entire memory inventory, initialized-byte fingerprint and symbol fingerprint. Java 21 source contract and the Java 25 headless workflow marker now require all eight. **No new PASS until exact-head CI confirms the runtime results.** Swing Review/Apply/Undo/Redo, independent review and merge remain outstanding; GA-08 PARTIAL. Synthetic-only, no physical MCU mapping claim.

## GA-08 — 2026-11-22: reject overlapping REGISTER approvals (PR #349)

The production atomic Apply now rejects two approved REGISTER rows whose byte spans intersect, including duplicate and partial overlaps, before any memory mutation. This closes an ambiguity distinct from the already tested MEMORY overlap guard. The disposable Ghidra witness checks both approval orders for both conflicts (four negative cases), unchanged memory inventory, initialized-byte SHA-256 and symbols. The Java 21 source contract and Java 25 genuine-headless Actions marker are updated. Candidate code only: exact-head CI, independent review, and actual Swing Review/Apply/Undo/Redo are **not yet verified**. GA-08 remains PARTIAL; no production project or host worker used.

## GA-08 — 2026-11-22: six bidirectional overlap cases verified at exact SHA (PR #349)

At `2daa550356b5c504812211e3c6e1e33af20f0142`, [Hardware Analysis run 45052740635](https://github.com/bogkom/GhidrAssist/actions/runs/45052740635) concluded SUCCESS for the Java 21 source gate, Java 25 extension build and configured isolated CPU32 headless witness. This is the first exact-head successful workflow after expansion from three to six overlapping MEMORY refusal scenarios (duplicate, partial boundary intersection and containment in both approval orders). [GA-18 package B run 45052740584](https://github.com/bogkom/GhidrAssist/actions/runs/45052740584) also concluded SUCCESS at that SHA. The results do **not** constitute a real Swing GUI Review/Apply/Undo/Redo acceptance, independent review, or permission to merge. GA-08 remains PARTIAL / PR #349 Draft. No ECU411 or production project touched; no physical MCU mapping inferred.

## GA-08 — 2026-11-22: bidirectional overlap refusal witness (PR #349)

At prior exact SHA `d66d8ac29eea98f42a40617dea14e03d7cfe8788`, [Hardware Analysis 45047186057](https://github.com/bogkom/GhidrAssist/actions/runs/45047186057) completed SUCCESS, including the existing three overlap-refusal cases. This is not a GUI Review/Undo witness. The current candidate expands the real disposable Ghidra production-Apply overlap cases to **six**: duplicate, partial intersection, and containment, each with both Review selection orders. For every refusal, the test requires no first MEMORY block, identical complete MEMORY inventory, and unchanged initialized-byte/symbol SHA-256. The workflow gate and Java 21 source contract now require six order-sensitive cases. These new cases are **not PASS** until Java 21, Java 25 extension build and isolated Ghidra run succeed on the final SHA. Swing GUI Review/Apply/Undo/Redo, independent review and merge remain outstanding; GA-08 PARTIAL. No original firmware or production project touched.

## GA-08 — 2026-11-22: executable overlap-refusal witness (PR #349)

Candidate adds three **real disposable Ghidra** negative cases to `GA08VerifyProductionApply.java`: duplicate MEMORY proposals, a one-byte boundary intersection and a contained proposal. Each invokes the production `HardwareApplyService.apply` on an initially unmapped synthetic region, requires the explicit ambiguous-approval exception and checks that the first block remains absent, the complete memory-block inventory is unchanged, and initialized bytes plus symbol identity retain their SHA-256 fingerprint. The Hardware Analysis workflow now requires `GA08 OVERLAPPING MEMORY RUNTIME REFUSAL PASS: cases=3`. This is **not PASS** until Java 21 regression, Java 25 extension build and isolated Ghidra run complete at the final SHA. GUI Review/Apply/Undo/Redo, independent review and integration remain outstanding; GA-08 PARTIAL. No production firmware or physical mapping evidence.

## GA-08 — 2026-11-22: refused Apply content-integrity candidate (PR #349)

Candidate commits `9b9922aa8bb2c992b177296f30be1f9f9615f79f` and `50d92b0cf2bd7ae02dc0c5392878a629d5258d84` extend the **genuine disposable CPU32 production-JAR** negative witness beyond whole-MEMORY geometry: SHA-256 over initialized memory bytes and a sorted symbol identity/source inventory must remain unchanged after both exact user-owned block refusal and mixed stale-selection refusal. The Hardware Analysis workflow now requires the new runtime marker `GA08 REFUSED APPLY CONTENT INTEGRITY PASS: exact=1 mixed=1`; process exit alone cannot satisfy it. This is a **candidate, not PASS** until exact-head Java 21, Java 25 extension build and genuine Ghidra checks complete. It does not verify Swing GUI Review/Apply/Undo/Redo, independent review or merge. GA-08 remains PARTIAL; all evidence is synthetic/static, not physical mapping.

## GA-08 / GA-18 B — 2026-11-22: exact-head successful revalidation (PR #349)

At exact commit `d465b36b3c3a6c026a1d6e73369c0a6c48965d2f`, [GA-18 package B run 45005467409](https://github.com/bogkom/GhidrAssist/actions/runs/45005467409) completed SUCCESS after the atomic refusal / separate SYNCR re-review harness correction. [Hardware Analysis run 45005467482](https://github.com/bogkom/GhidrAssist/actions/runs/45005467482) also completed SUCCESS on that same commit (Java 21 source regression, Java 25 full extension build, disposable CPU32 headless suite as configured). These are CI and isolated headless results, not evidence of Swing GUI Review/Undo or independent approval. GA-08 remains PARTIAL and PR #349 remains unmerged pending real GUI Review/Apply/Undo/Redo evidence, independent review, and dependency verification. Static MC68332 evidence is not physical execution or mapping.

## GA-08 / GA-18 B — 2026-11-22: stale Review negative and safe re-review candidate (PR #349)

[GA-18 package B 44996692756](https://github.com/bogkom/GhidrAssist/actions/runs/44996692756) failed at exact prior SHA `26e24acb79454e96d680cc0d25f8f628d2574132` in genuine isolated Ghidra: `Hardware Apply blocked by changed project state: SIMCR (Existing non-default label: USER_SIMCR_KEEP)`. This is the intended production fail-closed behavior introduced by GA-08, but the GA-18 B harness still expected partial success from a mixed stale Review selection. The harness now explicitly requires atomic refusal, checks the user SIMCR label, existing typed Word and QSM instruction remain intact, then separately re-reviews only SYNCR and requires positive Apply plus native Undo restoration. This is a **candidate**, not a new PASS: exact-head Java 21/25, GA-18 B real headless and other required workflows must complete. Swing GUI Review/Undo and independent review remain unverified; GA-08 PARTIAL. No physical execution or mapping inferred.

## GA-08 — 2026-11-22: exact-head whole-MEMORY refusal witness verified (PR #349)

[Hardware Analysis 44960178042](https://github.com/bogkom/GhidrAssist/actions/runs/44960178042) completed SUCCESS for exact SHA `b341bd5e495a83cda51a5ba97cabc767f599f403`, including Java 21 source contract, Java 25 Ghidra 12.1.4 PUBLIC extension build and four disposable CPU32 headless processes. This verifies the new whole-MEMORY inventory refusal assertions added after `25e13809`, not only the earlier persistence witness. Separate [GA-18 package B 44960178059](https://github.com/bogkom/GhidrAssist/actions/runs/44960178059) failed on the same SHA and is not counted as PASS. GA-08 remains PARTIAL: actual Swing GUI Review/Undo and independent review have not been established, and PR #349 is not eligible for merge. No physical CS decode or execution inferred.

## GA-08 — 2026-11-22: full MEMORY inventory on refused production batches (PR #349)

Previous exact head `25e13809d3c48772a3f7160dd86cd167ba402c56` passed [Hardware Analysis 44949305610](https://github.com/bogkom/GhidrAssist/actions/runs/44949305610), including Java 21, Java 25 full extension build and four genuine disposable CPU32 headless processes. This does not establish Swing GUI Review/Undo or independent review. New candidate adds sorted whole-MEMORY inventory assertions (geometry, name, type, initialization, R/W/X and volatility) around **both** the exact-size foreign block refusal and the mixed approved/blocked batch refusal in the first production-JAR witness. The existing workflow must execute these new assertions on the new exact SHA before PASS; no previous success is transferred. The late-write rollback remains verified only across the separate script transaction boundary, not by these immediate preflight assertions. GUI Review/Undo, independent review and integration remain outstanding; GA-08 PARTIAL. Synthetic-only; no physical CS mapping claim.

## GA-08 — 2026-11-21: independent persisted CS inventory uniqueness gate (PR #349)

[Hardware Analysis 44938308001](https://github.com/bogkom/GhidrAssist/actions/runs/44938308001) completed SUCCESS at exact prior SHA `c6b7cfe1e2f6184488a392dfcfb10692d0eee812`: Java 21 source contract, Java 25 extension build, and four disposable CPU32 headless processes including read-only CS reopen. This is **headless evidence only**, not GUI Review/Undo or formal GA-08 acceptance. The next candidate strengthens the fourth-process witness to reject *any additional* `CS_WINDOW_` block, not merely a duplicate with the expected name, and any overlapping block. Exact-head CI must rerun before PASS can be transferred to this candidate. GUI Review/Undo, independent review and merge remain outstanding. GA-08 PARTIAL; static synthetic mapping is not physical CS decode.

## GA-08 — 2026-11-21: Java 21 contract false-positive corrected (PR #349)

[Hardware Analysis 44933372526](https://github.com/bogkom/GhidrAssist/actions/runs/44933372526) on `343e2c43fae46af666280969bab40e251a9fba25` failed at Java 21 source-contract line 353, before Java 25 and all synthetic Ghidra processes. The contract rejected the text `currentProgram.save(` in a **comment** of `GA08PersistPositiveCs.java`, even though no executable save call existed. The contract now checks executable statement lines instead. This is a test-harness repair, **not** evidence of durable CS persistence. Exact-head Java 21, Java 25, four independent Ghidra processes, GUI Review/Undo and review remain required. GA-08 PARTIAL.

## GA-08 — 2026-11-21: final headless transaction production Apply candidate (PR #349)

[Hardware Analysis 44922503328](https://github.com/bogkom/GhidrAssist/actions/runs/44922503328) at exact SHA `df1e233bb6b167a7060e309453e67c8a2ec7faac` passed Java 21, Java 25 and processes 1–2; process 3 failed because the **second postScript** `GA08PersistPositiveCs` could not see the positive CS created by the preceding script (`GA08 SAVE FAIL: positive CS missing before save`). The first script had logged `program_changed=true cs_present=true`; this is evidence of a script-transaction boundary, **not** proof of durable persistence. Candidate now revalidates explicit synthetic CS Review and invokes the production Apply service in the final postScript transaction; normal headless lifecycle owns saving. The source regression and workflow demand a distinct final-transaction marker, while fourth independent read-only reopen remains the decisive durability gate. **Candidate only:** exact-head Java 21/25 and four real Ghidra processes not yet verified; GUI Review/Undo, independent review and merge outstanding. GA-08 PARTIAL; no original ECU411 or production project touched.

## GA-08 — 2026-11-21: preserve fourth-process persistence failure evidence (PR #349)

Exact SHA `a760b20a22a5a211c898828598e6bbdebad79c84` failed [Hardware Analysis 44906512460](https://github.com/bogkom/GhidrAssist/actions/runs/44906512460): Java 21 regression, Java 25 full extension build and first three genuine disposable CPU32 Ghidra processes passed; fourth read-only reopened process failed. Removing `-commit` from third `-process` did **not** prove durability. New candidate preserves all four synthetic process logs as a short-lived Actions failure artifact and prints `currentProgram.isChanged()` after positive CS Apply to distinguish dirty in-memory state from durable reopen. This is diagnostic evidence, **not** a persistence fix or PASS. Next: inspect the archived third/fourth-process logs and Ghidra save lifecycle, implement verified durable persistence, repeat exact-head Java 21/25 and four-process checks, then GUI Review/Undo and independent review. GA-08 PARTIAL; no original ECU411 or production project touched.

## GA-08 — 2026-11-21: non-versioned headless persistence correction (PR #349)

[Hardware Analysis 44897028868](https://github.com/bogkom/GhidrAssist/actions/runs/44897028868) on `1a7e29b6020083d0bc7c7a6532b01a7dcc97cd8f` failed the fourth read-only process (`CS_WINDOW_E00000_E0001F_PART_1` unmapped) although the third process created it in memory. The prior candidate used `-process ... -commit`; `-commit` is intended for repository check-in and is not a substitute for the normal save of a disposable local project. Candidate switches the third process to plain `-process` and updates the Java 21 source contract to forbid that flag. **Hypothesis only:** no persistence PASS until exact-head Actions execute all four processes. Java 25 build, Java 21 regression, GUI Review/Undo, independent review and integration remain separate gates. GA-08 PARTIAL; no production program touched.

## GA-08 — 2026-11-21: explicit durable CS checkpoint after fourth-process failure (PR #349)

[Hardware Analysis Actions 44887331984](https://github.com/bogkom/GhidrAssist/actions/runs/44887331984) on exact SHA `c3a2bf59df697ffd524e797b3ee18c1e57379b51` passed Java 21 source regression, Java 25 complete extension build, and three genuine disposable CPU32 Ghidra processes, but **FAILED** the fourth read-only reopen: `approved CS fragment not persisted exactly`. The third process had reported positive in-memory Apply, not durable persistence. Candidate adds an explicit program save after the approved positive CS creation, requires a distinct save marker in Actions, and prints the actual CS block identity on reopen failure; Java 21 source contract enforces the sequence. **No PASS for this candidate until exact-head CI confirms successful save and fourth independent reopen.** GUI Review/Undo, independent review and merge remain outstanding; GA-08 PARTIAL. No production projects, original ECU411 or physical CS mapping involved.

## GA-08 — 2026-11-21: fourth-process positive CS persistence checkpoint (PR #349)

Candidate adds a **fourth independent, read-only Ghidra 12.1.4 PUBLIC CPU32 process** after the third-process negative CS refusal and explicit positive Apply. It must reopen the disposable project and verify the exact persisted `CS_WINDOW_E00000_E0001F_PART_1` fragment, bounds, R/W/X, initialization and absence of duplicates, alongside both user-owned negative controls. The hardware extension workflow requires a distinct runtime marker; Java 21 source regression checks the fourth-process contract and ordering. Earlier exact head `9526320dbcb700a2060354c67ceff612cb1f9aee` had Hardware Analysis SUCCESS in [Actions 44883403596](https://github.com/bogkom/GhidrAssist/actions/runs/44883403596). **This new candidate is not PASS** until Java 21, Java 25 full extension build and actual fourth-process Ghidra execution on its exact SHA. GUI Review/Undo, independent review and integration remain outstanding; GA-08 PARTIAL. Synthetic static CS mapping is not evidence of physical decode.

## GA-08 — 2026-11-21: explicit positive CS creation after refusal (PR #349)

The third independent disposable CPU32 Ghidra process now pairs the negative user-owned CS overlap cases with an explicitly selected positive CS window at an initially unmapped synthetic address (0xE00000..0xE0001F). Production preflight must return MANUAL_REVIEW, production Apply must create exactly one uninitialized non-executable R/W CS fragment, and a second preflight/Apply must report ALREADY_PRESENT / idempotent skip without collateral memory changes. The workflow requires the distinct `GA08 CS EXPLICIT POSITIVE APPLY PASS` marker and the Java 21 source contract checks the gate. Candidate commits `efb3e50603fbb56c7b19a35174e8314d0ba62670`, `8da808e92876e4a543aa1dfd08fe5653734225ad`, `9cefa31a2a8bc541d595d112382e73a4943cfc42`. **No exact-head PASS claimed** pending Java 21/25 Actions and actual Ghidra run. GUI Review/Undo, independent review and integration remain outstanding. Static synthetic mapping is not physical CS decode evidence; GA-08 PARTIAL.

## GA-08 — 2026-11-21: repair failing Java 21 source contract on PR #349

[Hardware Analysis run 44863888861](https://github.com/bogkom/GhidrAssist/actions/runs/44863888861) on head `21bd48140058fd9bceb0493d4ede5d2bc9fe5391` failed at Java 21 source contract before Java 25 build: line 305 expected contiguous `!owned || block.isInitialized()`, but the production CS guard correctly places explicit lower/upper bounds checks between ownership and initialized flags. Commit `ddc75ce1449d83985a92c4a7ab543a25b347151f` repairs the regression to assert actual guard geometry, memory flags and ordering, without weakening the production refusal. **No PASS is claimed for this new head** until Actions complete. Java 25 build, genuine synthetic three-process headless and GUI Review/Undo remain distinct acceptance requirements; GA-08 PARTIAL, PR #349 unmerged. Synthetic-only; no physical mapping claim.

## GA-08 — 2026-11-21: CS ownership versus benign user memory (PR #349)

Candidate closes a remaining ownership gap: a fully covering user-owned uninitialized DEFAULT R/W CS block previously produced ALREADY_PRESENT solely from address coverage. Production preflight now permits existing CS coverage only for exactly named GhidrAssist CS windows/fragments, and blocks otherwise benign-looking user-owned blocks before computing gaps. The independent third-process synthetic CPU32 witness adds a benign R/W user-owned negative case alongside executable, readonly, unreadable and volatile, requiring BLOCKED preflight, rejected Apply, whole-inventory nonmutation, restoration and subsequent idempotent approved Apply. Java 21 source contract and Actions marker updated. **Candidate only:** exact-head Java 21/25 and genuine headless results pending; GUI Review/Undo, review and merge remain outstanding. No claim of physical CS mapping. GA-08 PARTIAL.

## GA-08 — 2026-11-21: volatile CS/module ownership negative witness (PR #349)

Candidate rejects volatile MEMORY blocks in production CS-window and exact/partial module preflight, even if their geometry and R/W/X flags otherwise appear safe. The independent third-process disposable CPU32 witness now toggles a user CS block volatile, requires BLOCKED preflight and refused Apply, checks a complete inventory including volatility, restores the fixture in finally, and requires a new CI marker plus Java 21 source contract. Commits `54900ca6302111883a1f31a373e98abc567b670a`, `11b3144545e7d41ef142bb4e91762cac70b094ae`, `47d3af3dcef5571ff6dc03d7fd1af9d0b2fae4df`, `132e12def67c09a9c081a8dd8effab5b5f76b6f5`. Exact-head Java 21/25 and genuine Ghidra execution are not yet confirmed; GUI Review/Undo, independent review and merge remain pending. GA-08 PARTIAL. Static/synthetic only; no physical CS mapping assertion.

## GA-08 — 2026-11-21: whole-inventory CS refusal witness (PR #349)

Candidate extends the independent third-process synthetic CPU32 production-JAR witness. For each executable, read-only and unreadable user-owned CS overlap, it captures a sorted snapshot of **every** MEMORY block (address bounds, name, type, initialization and R/W/X flags), then requires identical inventory after production preflight and after rejected Apply. This detects collateral changes beyond the named user controls or approved module. Source contract now checks both boundaries. Commits `03dde2b2ddbbe0d768130b0d98d9968d2bcd28ee` and `8c1f9a5d7ef7ee5ccf1a78a05c84aec4b3d4eb17`. Exact-head Java 21, Java 25, genuine three-process Ghidra, GUI Review/Undo and review are **not yet verified**; GA-08 remains PARTIAL and PR unmerged. This is static/synthetic evidence, not physical CS mapping.

## GA-08 — 2026-11-20: unsafe CS-window overlap refusal (PR #349)

Candidate production change rejects initialized, mapped, executable, unreadable, read-only or non-DEFAULT blocks overlapping a proposed CS window **before** coverage-based ALREADY_PRESENT/MANUAL_REVIEW decisions. This prevents a fully covered speculative external CS region from being treated as harmless solely because all addresses are mapped. The Java 21 source gate now checks this branch. Exact-head Java 21/25 and genuine Ghidra regression are **not yet verified** for this candidate; external CS decoding and wiring remain UNKNOWN. GA-08 PARTIAL, GUI Review/Undo and integration outstanding. Synthetic-only.

## GA-08 — 2026-11-20: explicit Java 21 / Java 25 evidence separation (PR #349)

[Hardware Analysis Actions 44779805067](https://github.com/bogkom/GhidrAssist/actions/runs/44779805067) completed SUCCESS for exact head `31b1c683bb4163a411eb04a487e85c921ecedb14`; this establishes the then-current workflow, not GUI Review/Undo or formal GA-08 acceptance. The subsequent candidate adds a distinct Java 21 source-regression environment and version assertion, then restores and asserts Java 25 before the full official Ghidra 12.1.4 PUBLIC extension build. A source contract checks the job ordering. This new candidate is unverified until exact-head Actions finish. GA-08 remains PARTIAL; GUI Review/Undo, independent review and merge remain outstanding. Synthetic-only.

## GA-08 — 2026-11-20: third-process fixture permission normalization (PR #349)

[Actions 44749995774](https://github.com/bogkom/GhidrAssist/actions/runs/44749995774) on `7d364553a8775812ac4f042a681a8ac0d4588762`: source contract, Java 25 full extension build, first synthetic CPU32 production Apply/rollback, and second-process reopened Apply all succeeded. The third independent process failed with `GA08 POST-REFUSAL FAIL: persisted block properties changed: GA08_USER_CONFLICT`. Fixture setup had created user blocks without explicitly setting read/write/execute flags, whereas the third-process witness required readable+writable+non-executable blocks. Candidate fix now sets those flags for both controls during committed fixture setup and checks this contract in the source regression. This is a candidate fixture repair, **not** a third-process PASS until exact-head Actions. GA-08 remains PARTIAL; GUI Review/Undo, Java 21 source evidence, review and merge remain pending. Synthetic only.

## GA-08 — 2026-11-20: same-name unsafe permissions negative control (PR #349)

Candidate commit `aef8ec0cc96a299d554e837fe059b5d0537e72e3` extends the independent reopened-project Ghidra witness: a disposable user block is temporarily renamed to match the hardware module, then tested with executable and read-only permissions. Both production `preflight` and `apply` must refuse each variant; the test restores original user block name and permissions in `finally`. Marker `GA08 REOPEN PERMISSION REFUSAL PASS` is **not yet verified** on this SHA. This is a genuine synthetic headless candidate, not GUI Review/Undo evidence; GA-08 remains PARTIAL pending exact-head CI, Java 21/25, GUI and review. No original ECU411 or production project modified.

### GA-08 — 2026-11-20: repair exact-head source regression gate (PR #349)

[Actions 44699356439](https://github.com/bogkom/GhidrAssist/actions/runs/44699356439) on `111c8a6c824dacf098b8040c404421711151496f` failed before the Java 25 build: the Python source contract compared the exact-block permissions guard against the **first** `State.ALREADY_PRESENT` in `memoryDecision`, which belongs to the independent CS-window branch. The partial-block assertion likewise used a generic enum occurrence. Commit `eb7b32989199184b9fc63a244974b13aaf3a6d79` anchors both ordering checks to their specific return descriptions, retaining both permission guards without claiming an unexecuted PASS. Exact-head Java 21, Java 25, negative runtime permission witness, GUI Review/Undo and integration remain required; GA-08 PARTIAL.

### GA-08 — 2026-11-20: exact module permissions fail closed (PR #349)

Production `HardwareApplyService.memoryDecision` now rejects an exactly covering, correctly named module block when it is executable, unreadable or non-writable. Matching name, address and size alone do not authorize treating altered memory permissions as a completed GhidrAssist module. The same permission refusal also applies to partially covering legacy blocks before a join/UPGRADE, preventing an executable or permission-incompatible block from being merged into a hardware region. The Java 21 source contract checks both exact and partial guards; candidate commits `ff4a5f25e96d5013225f0a45a5b052d215a9c0ff` and `fcf3f52023632face8e89b32a0cd5a957ac66eed`, `00ea00658a6500088065f29ff6f03d888f513746` and `d5afc4b8faad6762dad6e72672897b5401f9a3b9`. This is **source-level candidate only**: no exact-head Java 21 execution, Java 25 build, genuine negative permission fixture or GUI Review/Undo PASS yet. Existing third-process persistence evidence remains distinct. GA-08 PARTIAL, PR #349 Draft; synthetic projects only.

## GA-08 — 2026-11-20: independent post-refusal persistence witness (PR #349)

Exact previous head `91139bf3e1b017253ac7ea898f9db4cd778c72ca` passed the Hardware Analysis extension workflow [44678747139](https://github.com/bogkom/GhidrAssist/actions/runs/44678747139), including Java 25 extension build, production-JAR headless Apply/rollback and reopened ownership-refusal markers. New candidate adds a **third independent Ghidra headless process** after the reopened process has rejected overlapping and exact-size user-owned MEMORY. The new process must confirm both user blocks and the approved module persist unchanged and the approved module remains idempotent. The existing source contract now checks this distinct process and required runtime marker. This verifies persisted nonmutation after rejected operations, not GUI Undo or physical MCU execution. Exact new-head Java 21 source regression, Java 25 full build, third-process runtime PASS, GUI Review/Undo, review and merge are not yet established; GA-08 remains PARTIAL. Synthetic fixture only.

## GA-08 — 2026-11-20: independent fixture transaction boundary (PR #349)

[Actions 44657447258](https://github.com/bogkom/GhidrAssist/actions/runs/44657447258) on exact SHA a86710d572f8e9a5b24b1f17708fd26486fb0959: Java 25 full extension build and source contract SUCCESS; genuine CPU32 headless FAILURE. After late rollback, the independent GA08_USER_CONFLICT block was missing because both negative-control blocks had been created inside the same outer GhidraScript transaction that was later rolled back. This was a test-fixture transaction-scoping defect, not evidence that production Apply deleted preexisting user blocks. The witness now uses a dedicated setup postScript to commit both controls before a separate failure-injection postScript, then checks rollback and positive Apply in a third postScript. Workflow requires setup marker and regression verifies script order. Candidate only: exact-head Java 21, Java 25, genuine headless and GUI Review/Undo still required. GA-08 PARTIAL; synthetic-only.

## GA-08 — 2026-11-20: reject exact-size user-owned module blocks (PR #349)

Production `HardwareApplyService.memoryDecision` no longer treats exact address/length coverage by an arbitrary user-owned block as `ALREADY_PRESENT`. Exact coverage now requires a recognized legacy/module name and safe uninitialized, non-mapped DEFAULT memory; otherwise it fails closed as BLOCKED. A disposable CPU32 witness now creates an exact-size user block and requires refusal and preservation, with a required CI marker and source contract. Candidate SHA will be verified after CI; no Java 21/25 or headless PASS is claimed for this change yet. Existing late rollback and positive/idempotent witnesses remain required. GA-08 PARTIAL; GUI Review/Undo and reopen persistence still pending. No physical MCU or production project touched.

## GA-08 — 2026-11-20: verify rollback across GhidraScript transaction boundary (PR #349)

[Actions 44634673562](https://github.com/bogkom/GhidrAssist/actions/runs/44634673562) on `ab403643034c8368493a41f6afb14a6dd1fb831d`: Java 25 extension build reached the genuine headless witness; stale-conflict preflight printed PASS, but late rollback assertion failed **inside the same GhidraScript** after a nested production transaction. This does not establish whether the outer script transaction ultimately rolls back. The candidate now splits late failure injection from verification into sequential headless postScripts: the second script checks the region after the first script's transaction boundary, then tests positive Apply and idempotence using the built production JAR. Source regression and workflow are updated together. Exact-head Java 21, Java 25, headless result, GUI Review/Undo and persistence remain pending; GA-08 PARTIAL. No ECU411 or physical mapping tested.

## GA-08 — 2026-11-19: CI evidence visibility repair (PR #349)

[Actions 44604621316](https://github.com/bogkom/GhidrAssist/actions/runs/44604621316) on `11063fead2941191961599476da6e62373086803`: source regression SUCCESS, Java 25 full extension build SUCCESS, but genuine production Apply witness FAILURE. The headless process returned without a nonzero shell error and a bare `grep -q` for the required assertion marker failed, hiding the actual Ghidra log. The existing PR now prints the synthetic headless log whenever either rollback or positive marker is missing, explicitly rejects missing markers even when analyzeHeadless exits zero, and adds a source regression for this evidence gate. This repairs observability, **not the production witness itself**. Exact-head Java 25, genuine Apply/rollback/Undo, Java 21, review and integration remain pending; GA-08 PARTIAL. No physical mapping or production project was tested.

## GA-08 — 2026-11-19: genuine production witness classloader repair (PR #349)

[Actions 44593764346](https://github.com/bogkom/GhidrAssist/actions/runs/44593764346) on `96d1042372676d7af6608745a4e6af1ee74d60bc`: Java 25 full extension build and GA-08 source regression SUCCESS; genuine CPU32 headless Apply witness FAILURE with `NoClassDefFoundError: ghidra/program/model/data/AbstractUnsignedIntegerDataType` while loading the production extension via a URLClassLoader parented to the script loader. Candidate fix delegates the extension JAR loader to Ghidra's `Program` API classloader, and refuses witness execution unless the opened program is the disposable `ga08-synthetic.bin`. This is a candidate correction, **not** a real Ghidra PASS; exact-head CI, real Apply rollback/idempotence, UI Review/Undo, Java 21 evidence and review remain required. No production projects or host workers used.

## GA-08 — 2026-11-19: reject candidate annotation on existing code (PR #349)

Production `HardwareApplyService.annotationDecision` now blocks a speculative TPURAM candidate label when its mapped address contains an existing instruction; no label or PLATE comment is written to executable analysis. The same guard is used during live transaction preflight, so a code conflict discovered after Review aborts the whole Apply transaction. Added a source-contract negative guard. Branch `work/ga08-atomic-apply-preflight-20261119`, code SHA `990f42bbaf03774a4d86614e087151966b30984d`. **Candidate only**: source-contract execution, exact-head Java 25 build, Java 21 regression and real isolated positive/negative Apply/Undo evidence remain outstanding. No claim of physical execution or GA-08 formal PASS.

## GA-08 — 2026-11-19: incomplete TPURAM candidate provenance (PR #349)

Production Apply now distinguishes an existing USER_DEFINED candidate label with a missing TPURAM provenance PLATE comment from a fully applied annotation. The former requires explicit MANUAL_REVIEW and adds only the missing comment, preserving the existing symbol; the latter remains ALREADY_PRESENT. A conflicting user label is still BLOCKED. Source-contract regression is included in the existing Java 25 extension workflow. Candidate branch `work/ga08-atomic-apply-preflight-20261119`, latest code checkpoint `ca7ee9faf7a59802f93540a1f2918842b6f36d2a`. This is **not a genuine Ghidra runtime or Undo PASS**; exact-head CI, positive/negative isolated Apply/Undo and review remain necessary. GA-08 stays PARTIAL.

## GA-08 — 2026-11-19: register label/data conflict fails closed (PR #349)

Production `HardwareApplyService.registerDecision` now checks the entire proposed register range for compatible defined data **before** accepting a matching existing symbol as ALREADY_PRESENT. Instructions, partial/incompatible data and nonmatching user symbols are BLOCKED; a matching label with undefined bytes remains eligible for a definition rather than silently treated as completed. This prevents a stale Review selection from hiding incompatible user code/data. The source regression covers ordering and refusal, but is **not a Ghidra runtime assertion**. Candidate branch `work/ga08-atomic-apply-preflight-20261119`; exact-head Java 25 build, Java 21 regression and real isolated positive/negative Apply/Undo tests remain required. No physical MCU or production-project claims.

## GA-08 — 2026-11-19: fail-closed mutation outcome and PR CI trigger

The same PR #349 now rejects any approved READY/UPGRADE/MANUAL_REVIEW row whose mutation returns false, throwing inside the existing transaction instead of committing earlier successful rows as a partial batch. ALREADY_PRESENT remains an explicit idempotent skip. The source regression checks the abort and commit ordering, and the pull_request workflow now includes changes to its regression script in path filters. Candidate SHA `632bd5d77c2ab416802ae9d8a601431a1fc4d003`; **not GA-08 PASS** until exact-head Java 25 build and genuine isolated Ghidra transaction/Undo positive and negative evidence, Java 21 regression, and review. This is not evidence of physical MCU execution.

## GA-08 — 2026-11-19: atomic live-preflight Apply candidate

The production `HardwareApplyService.apply` now re-evaluates every approved row against the live Program **inside the same Ghidra transaction**, immediately before mutation. A newly BLOCKED row throws instead of silently skipping, so the existing `endTransaction(transaction,false)` rolls back earlier changes in the batch; ALREADY_PRESENT rows remain idempotent skips. This protects against stale Review selections and partial mutation of conflicting user analysis. Branch `work/ga08-atomic-apply-preflight-20261119` adds a source-order regression to the existing full Java 25 extension workflow. **Candidate, not PASS**: exact-head CI and a genuine isolated Ghidra positive/negative transaction + Undo witness are required before merge or formal GA-08 acceptance. No production firmware or host workers used.

## GA-12 — 2026-11-19: Java 21 / full Java 25 build evidence gate (PR #348)

The existing GA-12 PR workflow now provisions and checks Java 21 in its source-regression job and requires a full `buildExtension` using the official Ghidra 12.1.4 PUBLIC Gradle wrapper on Java 25 before executing the isolated synthetic headless persistence sequence. The built ZIP must contain a JAR; its SHA-256 is archived with the Ghidra evidence. Candidate workflow commit `96604f64caac05ddfb658254253979a28a73b1e2`; results are **not yet verified** for this head. Java 21 presence alone is not proof of Java 21 Java-source compilation; Python contract regressions remain separately classified. Full product Review/Apply/Undo persistence remains unproven, so GA-12 is PARTIAL. No host worker or production project used.

## GA-12 — 2026-11-19: bind isolated Apply/rollback to fixed fixture (PR #348)

The authorized annotation script now requires both the supplied program name and the actually opened Ghidra program name to equal the hard-coded disposable `ga12-synthetic.bin` fixture; a caller can no longer authorize changes to an arbitrary named CPU32 project simply by supplying that project's name. The source contract checks this guard. This is a safety boundary improvement, **not** proof of product Review/Apply/Undo or full GA-12 acceptance. Exact-head CI is pending; Java 21 regressions and full Java 25 extension build are still required.

## GA-12 — 2026-11-19: authorized Apply rejects independently tampered USER_DEFINED symbol (PR #348)

Candidate `fc6bb0e37e2b871493445d23be24b12ec6e77e07` adds a genuine isolated Ghidra negative path: invoke authorized annotation Apply on the separately restored project with an intentionally renamed USER_DEFINED symbol; require `GA12_UNRELATED_ANALYSIS_CHANGED` and absence of Apply success, then reopen independently and require the symbol-mismatch verifier still rejects it. Source contract and CI now require `GA12_UNRELATED_ANALYSIS_REJECTION_NONMUTATION_PASS`. This is **candidate only** until exact-head Actions and review; no full Java 25 extension build, Java 21 regression, product Review/Apply/Undo or formal GA-12 PASS is claimed. No production data or host workers used.

## GA-12 — 2026-11-19: genuine authorization boundary negative control (PR #348)

The same active PR branch now exercises a **valid** closed synthetic Ghidra snapshot through `restore` **without** `--authorize-isolated-restore`. The smoke must reject the request and prove no destination was created; the source contract and actual Actions headless evidence gate require `GA12_UNAUTHORIZED_RESTORE_REJECTED`. Candidate SHA `038841ff2bd25621c2aeba7b38b7c3802e44079b`; **not PASS** until exact-head CI. This tests a CLI authorization boundary, not in-process Review/Apply/Undo durability. Java 21 source regressions, full Java 25 extension build and formal GA-12 acceptance remain outstanding. No production project used.

## GA-12 — 2026-11-18: independent persisted symbol tamper calibration candidate

Branch `work/ga12-label-tamper-calibration-20261118` adds a third disposable restored project, renames its USER_DEFINED symbol using the genuine Ghidra symbol API, and requires an independent headless verifier to reject the persisted symbol mismatch. A further fresh process reopens the pristine project to check isolation. Source regression covers both negative and positive process witnesses; this is **candidate code, not a PASS** until exact-head Java 21, Java 25 full extension build, genuine Ghidra 12.1.4 PUBLIC execution, review and integration. It does not establish durable Review/Apply/Undo, rollback or formal GA-12 completion. No original firmware, production project or host worker is used.

## GA-12 — 2026-11-18: PR #347 integrated — negative-path durability and tamper isolation

PR [#347](https://github.com/bogkom/GhidrAssist/pull/347) squash-merged from exact head `30b5414438606f6c0e4d35cc310fc2d4597b39f3` as `f9f43a6858d16509c63db7a97de2379574d941e7`. [Actions 44396707256](https://github.com/bogkom/GhidrAssist/actions/runs/44396707256) SUCCESS: Python source regressions, shell syntax and genuine disposable CPU32 Ghidra 12.1.4 PUBLIC on Java 25. Headless log explicitly records `GA12_REJECTED_RESEED_NONMUTATION_PASS`, `GA12_TAMPER_DETECTION_PASS`, `GA12_TAMPER_ISOLATION_PASS`, `GA12_GENUINE_REOPEN_PASS`; the tampered copy and pristine restored project were opened in independent processes. [Actions 44396707315](https://github.com/bogkom/GhidrAssist/actions/runs/44396707315) SUCCESS for standalone script compilation against Ghidra API. Diff reviewed before merge. This is **not** Java 21 regression evidence or a full Java 25 extension build, and does not demonstrate Review/Apply/Undo durability, GUI or formal GA-12 completion. GA-12 remains **PARTIAL**. No production projects or host workers used.

## GA-12 — 2026-11-18: PR #347 exact-head genuine smoke repair and tamper isolation

[Actions 44386707092](https://github.com/bogkom/GhidrAssist/actions/runs/44386707092) on `98cc059bca5f0b76d5eae7fa06c8df152e93e59c` returned source-regressions SUCCESS but genuine-project-reopen FAILURE **before Ghidra execution**: the source contract expected two verify invocations although the negative tamper control introduced a third. The same branch now aligns the contract and adds a fourth independent headless reopen of the pristine restored project after tampering a separate disposable copy. The required marker `GA12_TAMPER_ISOLATION_PASS` is emitted only after persisted comments and USER_DEFINED symbol verify again. These are **unverified candidate changes** pending exact-head Java 21 checks, Java 25 full extension build, genuine synthetic Ghidra execution, review and merge. No Review/Apply/Undo durability or formal GA-12 PASS is implied. No production data or host worker used.

## GA-12 — 2026-11-18: independent negative verifier calibration (PR #347)

Candidate head `147b72a1a3bcf736a6eca57cecbca952766e29ad` extends the same package with a separate restored copy, an intentional EOL annotation mutation in a real headless Ghidra process, and a fresh verifier process that must report a persisted-annotation mismatch. The original restored copy remains untouched by this calibration. Source regression checks the negative control and failure markers. This is **not PASS evidence** until exact-head Actions verify Java 21 source checks, Java 25 full extension build, and the genuine Ghidra 12.1.4 PUBLIC headless run. It does not demonstrate Apply/Undo history or formal GA-12 completion.

## GA-12 — 2026-11-18: rejected reseed nonmutation candidate

Branch `work/ga12-reseed-nonmutation-20261118` extends the disposable CPU32 genuine headless smoke: after a rejected duplicate seed, a third independent Ghidra process must reopen the restored project and verify both persisted comments and the USER_DEFINED label. This detects partial writes or loss of analysis objects caused by the negative path, rather than trusting a failure marker alone. Source regression requires the extra verify invocation and failure gate. **Candidate only** until exact-head Actions, Java 21 source checks, Java 25 full extension build and genuine Ghidra 12.1.4 PUBLIC execution are verified. No in-process Undo, Apply replay, GUI acceptance or formal GA-12 PASS is implied; GA-12 remains PARTIAL.

## GA-12 — 2026-11-18: PR #346 genuine reseed negative-path repair

[Actions 44341890969](https://github.com/bogkom/GhidrAssist/actions/runs/44341890969) on candidate `af7bad5d91503a07115318d47cadf7b64da9a137` reported source-regressions SUCCESS but genuine-project-reopen FAILURE; [script compilation 44341890947](https://github.com/bogkom/GhidrAssist/actions/runs/44341890947) SUCCESS. Inspection of the genuine smoke revealed four doubled backslashes in the negative reseed command, splitting the headless invocation instead of continuing shell lines. On the same PR branch, `91d63a671ad010dc45f1bac473761f38fe979c2b` repairs the invocation and `a47ed050134b6a204ebec592a5382f6faeda2788` adds a source guard against doubled backslash-newline. These are **candidate fixes**, not a verified genuine Ghidra PASS; exact-head CI and Java 21/Java 25 full-build evidence remain required. Even a successful symbol/comment reopen does not establish Review/Apply/Undo persistence. GA-12 remains **PARTIAL**.

## GA-12 — 2026-11-18: two-site analysis persistence candidate

Branch `work/ga12-multi-annotation-persistence-20261118` extends the genuine isolated CPU32 reopen witness to two distinct database annotations: PLATE at fixture start and EOL at start+2. Both are required after a closed-project snapshot/restore; seed refuses either pre-existing annotation. A separate Python source contract is executed before the genuine smoke, and the existing Java 25 Ghidra workflow runs that smoke. This is **candidate code only** pending exact-head Java 21 source checks, Java 25 extension build, genuine isolated Ghidra 12.1.4 PUBLIC run, review and merge. No Undo/Apply replay or GUI acceptance is implied. GA-12 remains **PARTIAL**.

## GA-12 — 2026-11-18: persisted synthetic analysis annotation integrated (PR #344)

PR [#344](https://github.com/bogkom/GhidrAssist/pull/344) reviewed and squash-merged from exact head `07ac699b13196120d7f6e32ba3ab131f59bd4178` as `27318d954d2c6a4d66577244b734e6e34be289e8`. [Actions 44300786356](https://github.com/bogkom/GhidrAssist/actions/runs/44300786356) SUCCESS on exact head: Python 3.11 positive/negative source regressions, Bash syntax and actual Java 25 Ghidra 12.1.4 PUBLIC synthetic CPU32 import, plate-comment seed, closed-project snapshot/verify, corrupt snapshot rejection, authorized restore and independent process reopen with persisted comment witness. [Actions 44300786314](https://github.com/bogkom/GhidrAssist/actions/runs/44300786314) SUCCESS: script compilation against Ghidra API. Reviewed six-file diff and genuine job log before merge. This verifies one persisted analysis annotation, not in-process Undo, Apply replay, GUI, new Java 21 tests or full Java 25 extension build. GA-12 remains **PARTIAL** pending those distinct criteria. No production data or host workers used.

## GA-12 — 2026-11-18: persisted annotation witness CI repair (PR #344)

[Actions 44291176465](https://github.com/bogkom/GhidrAssist/actions/runs/44291176465) FAILED on candidate `8c2022241e4abdaacc2588b86c1ff0949cc06fe5`: source regression still required two occurrences of an old reopen marker while the new seed/verify contract uses distinct `GA12_ANALYSIS_SEEDED` and `GA12_ANALYSIS_PERSISTED_PASS`; genuine headless compilation scanned unrelated extension-dependent scripts in the shared `ghidra_scripts` path and could not load the GA-12 witness. The repair copies only `GA12VerifyRestoredProgram.java` into an isolated temporary script directory and aligns source assertions with the new witness. This repair is **unverified** pending exact-head Actions and genuine Ghidra execution; Java 21 regression and full Java 25 extension build are not implied. GA-12 remains **PARTIAL**, with Review/Apply/Undo durability unproven.

## GA-12 — 2026-11-18: persisted Ghidra database annotation candidate (branch work/ga12-persisted-analysis-witness-20261118)

The genuine isolated project smoke now seeds a synthetic plate comment through Ghidra's Listing API during initial import, then requires its exact value in a distinct headless process after closed-project snapshot and authorized restore. This extends the existing raw-byte/language witness to persisted *analysis database state*, with a negative missing/mismatched-comment path that fails closed. Source-contract regression and branch-triggered Java 25 genuine Ghidra Actions are wired; **no PASS is claimed until exact-head CI completes**. This is not a transaction replay, durable Undo journal, production Apply authorization, or formal GA-12 completion. No ECU411 or production project is used. GA-12 remains **PARTIAL**.

## GA-12 — 2026-11-18: isolated project snapshot/reopen integrated (PR #343)

PR [#343](https://github.com/bogkom/GhidrAssist/pull/343) was reviewed and squash-merged from exact head `6f63b6cc80c91c26579b029aae6a75de06fadd54` as `7e315bd5c1337ab8d7e1daafe3310394bd35cb94`. [Actions 44272862237](https://github.com/bogkom/GhidrAssist/actions/runs/44272862237) SUCCESS: Python 3.11 source/CLI regressions, Bash syntax and Java 25 genuine isolated Ghidra 12.1.4 PUBLIC synthetic CPU32 project import, offline snapshot, corrupt-copy rejection, authorized fresh-location restore and program reopen witness. [Actions 44272862450](https://github.com/bogkom/GhidrAssist/actions/runs/44272862450) SUCCESS: Ghidra API script compilation. This is genuine isolated headless evidence, not GUI acceptance or a full Java 25 extension build; no new Java 21 regression run is claimed for this package. Offline project recovery does not restore in-process Apply/Undo history or satisfy all durability/recovery acceptance criteria. GA-12 remains **PARTIAL**. Static MCU evidence does not establish executed firmware, active SIMCR/MM, VBR/ISR or physical CS mapping.

## GA-12 — 2026-11-18: genuine smoke negative-path repair and CI syntax gate (PR #343)

The genuine synthetic reopen shell script's corrupt-checkpoint rejection command had two doubled backslashes at end of line, causing malformed argument continuation. Commit `736bf8c029e1be0f57f475e556aa3adf43246660` corrects both; the dedicated source workflow now runs `bash -n` and watches the smoke/witness paths (`f1123cf6afd5646787cf2f18f04b68a189ffd4aa`). This is a **candidate repair**, not a genuine Ghidra run or formal GA-12 acceptance. Exact-head CI and Java 25 Ghidra 12.1.4 PUBLIC import/snapshot/corruption rejection/reopen remain required; Review/Apply/Undo durability is separate. GA-12 stays **PARTIAL**.

## GA-12 — 2026-11-18: isolated offline project copy candidate (PR #343)

PR [#343](https://github.com/bogkom/GhidrAssist/pull/343) adds an offline snapshot and restore of a CLOSED disposable synthetic Ghidra project directory, with per-file SHA-256 manifest, fail-closed integrity checks, staging into a fresh destination, explicit isolated-restore authorization, source regressions and dedicated Actions workflow. Candidate only: no exact-head CI, Java 21/25 full build, actual isolated Ghidra 12.1.4 PUBLIC reopen, Review/Apply/Undo acceptance or review is yet verified. This is a filesystem copy, not Ghidra transaction replay, in-process Undo, or a safe snapshot of an open project. GA-12 remains **PARTIAL**. No ECU411, production project, Supervisor or host workers touched.

## GA-12 — 2026-11-18: verified recovery handoff integrated (PR #342)

PR [#342](https://github.com/bogkom/GhidrAssist/pull/342) was squash-merged as `0940b2a577fdb3faf416c6a625c9c22d5f5290c1` from exact head `1d48dd0fb98257a0566d452de10357fe52ee32b6`. [Actions 44196323936](https://github.com/bogkom/GhidrAssist/actions/runs/44196323936) completed SUCCESS for Python 3.11 compilation, checkpoint recovery positive/negative regressions and verified handoff positive/negative regressions. Review covered the 5-file diff, CLI boundaries, real verifier invocation and explicit non-authorization of Apply. This is **source/evidence-contract CI**, not Java 21/25 or a genuine isolated Ghidra runtime acceptance. No Ghidra project state restoration or Apply replay is implemented; GA-12 remains **PARTIAL**. Static evidence does not prove firmware execution, active MM/VBR/ISR or physical mapping.

## GA-12 — 2026-11-17: digest-bound recovery handoff integrated (PR #341)

PR [#341](https://github.com/bogkom/GhidrAssist/pull/341) was squash-merged as `40e622b9d3bc368d1108f9a031b39cfd9e7cab3c` from exact head `efeac26ae514592073f72919ba98b0deaa832523`. [Actions 44153755625](https://github.com/bogkom/GhidrAssist/actions/runs/44153755625) reported SUCCESS for Python 3.11 recovery-source compilation and positive/negative regressions. The read-only selector now supplies SHA-256 of both selected persisted artifacts on RECOVERABLE; consumers must independently rehash before use. This is **source/evidence-contract CI only**, not Java 21/25 or genuine isolated Ghidra execution. No project state restoration, Apply replay or formal GA-12 completion is claimed. GA-12 remains **PARTIAL** pending authorized, reviewable restoration with Undo and genuine isolated Ghidra acceptance. Static evidence does not establish executed firmware, active MM/VBR/ISR or physical mapping.

## GA-12 — 2026-11-17: read-only checkpoint recovery selector integrated (PR #340)

PR [#340](https://github.com/bogkom/GhidrAssist/pull/340) was reviewed and squash-merged as `38172b31c0fdf77b246a4416d2aa09b967e489b5` from exact head `5c85f782753164a02fe6f849600c56a36bcd034e`. [Actions 44131822151](https://github.com/bogkom/GhidrAssist/actions/runs/44131822151) reported SUCCESS for the Python 3.11 recovery-source job, including compilation and positive/negative regression suite invoking the real persisted JSON/log verifier. This run is **source/evidence-contract CI only**; it is not a new Java 21/25 build or genuine isolated Ghidra run. The selector refuses a corrupt/FAIL newest checkpoint by default, permits older evidence only with explicit `--allow-prior`, and preserves rejected evidence. It does not restore Ghidra program state or replay Apply. GA-12 remains **PARTIAL** pending formal durability/recovery acceptance. No firmware execution, active SIMCR/MM, VBR/ISR or physical mapping is inferred.

## GA-12 — 2026-11-17: read-only checkpoint recovery selection candidate

Branch `work/ga12-checkpoint-recovery-selection-20261117` adds `scripts/recover-ga12-cpu32-checkpoint.py`, source regressions, a dedicated Actions job and `docs/ga12-checkpoint-recovery.md`. The selector checks the newest UTC-named persisted checkpoint using the existing JSON/log verifier and refuses corrupt, FAIL, missing or symlinked evidence; older valid checkpoints are considered only with explicit `--allow-prior` and rejected newer evidence remains visible. It never modifies artifacts or replays Apply. This is **unverified candidate code** pending exact-head Actions, review and merge. It does not satisfy the full GA-12 durability/recovery criteria or prove executed ECU411 behavior, active SIMCR/MM, VBR/ISR or physical mapping.

## GA-12 — 2026-11-17: persisted checkpoint read-back integrated (PR #339)

PR [#339](https://github.com/bogkom/GhidrAssist/pull/339) merged into `master` as squash `1c8f9166b6bd39dbb086cc7917aec99d95e47818` from exact tested head `636b8ad7b9e1058f0cd5dbc0d40b0151f46ec2d8`. [Actions 44088037273](https://github.com/bogkom/GhidrAssist/actions/runs/44088037273) reported SUCCESS for both Java 21 static-correlation/source tests and Java 25 full extension build with actual isolated synthetic Ghidra 12.1.4 PUBLIC headless execution. The genuine job ran the new independent JSON/log read-back gate and runtime decoder provenance check; both job steps completed successfully. A PR review comment recorded scope and limitations before merge. This integrates read-only checkpoint verification and tamper rejection, **not** formal completion of GA-12 recovery/persistence criteria. Synthetic headless success cannot prove executed ECU411 behavior, active SIMCR/MM, VBR/ISR or physical CS mapping. No production data or host systems touched.

## GA-12 — 2026-11-17: persisted checkpoint read-back verification candidate (PR pending)

The new read-only `scripts/verify-ga12-cpu32-checkpoint.py` validates the *saved* JSON and evidence log together: exact source SHA, fixed synthetic fixture digest, schema, version, log SHA-256, marker ordering, counts, failure dominance, exit status and explicit FAIL classification. It rejects missing/truncated/oversized or tampered artifacts and does not modify the source checkpoint. Source-level positive and negative tests are wired to the Java 21 job; the independent verifier also gates the actual Java 25 isolated Ghidra job before archiving evidence. This is a **candidate** until exact-head Actions verify Java 21, Java 25 build, genuine isolated Ghidra 12.1.4 PUBLIC and the new read-back gate. A consistent checkpoint does not establish runtime MCU execution, active SIMCR/MM, VBR/ISR or physical mapping. GA-12 remains PARTIAL pending review and integration.

## GA-12 — 2026-11-17: immutable structured CPU32 checkpoint, log binding (PR #338)

The isolated CPU32 runner now reserves the JSON checkpoint **before** launching Ghidra, rejecting an occupied destination without executing the process or overwriting prior evidence. For runs with an evidence log, the JSON includes `evidence_log_sha256` computed over the exact preserved log bytes after the final verdict; the genuine Java 25 CI job checks that digest against the archived log. Source regressions cover no-launch on collision and the positive log/hash relationship. Candidate head `bd6960655c95bdecb10c0fa5d8af8deebcd44644` is **not** a formal GA-12 PASS: exact-head Java 21, Java 25 build and genuine isolated Ghidra checks, failure-path review and merge are still required. Mock launcher tests cannot establish real CPU32 behavior. No production ECU411 or Ghidra project touched.

## GA-12 — 2026-11-17: structured genuine CPU32 evidence integration (PR #338)

On existing branch `work/ga12-cpu32-machine-readable-evidence-20261117`, commits `0f2ec153ed5d0e005c52192d01890bd3972495c6`, `97e70aa1d1746e1abdeee12819fbf877e6ea22a5` and `da13b08125d4ccaafe58dbc784881b834d12af2d` connect the new machine-readable checkpoint to the actual process verdict (including nonzero exit), correct the mock regression launcher, and require/archive the JSON result in the Java 25 genuine Ghidra workflow. Earlier PR code did not invoke the structured verdict after normal process completion; that would have prevented PASS reports and failure reports for nonzero exits. The CI JSON assertion is a distinct gate from runtime decoder provenance, and the raw Ghidra log remains separately archived. These are candidate changes only: exact-head Java 21/25 and genuine isolated Ghidra results have not yet been verified. GA-12 remains PARTIAL; mock runner output cannot prove actual Ghidra execution, and static reachability cannot establish executed MCU behavior.

## GA-12 / GA-01 — 2026-11-17: structured isolated CPU32 checkpoint candidate

Branch `work/ga12-cpu32-machine-readable-evidence-20261117` extends the existing isolated CPU32 runner with optional exclusive `--result-json` output. Schema 1 records the asserted full source SHA, fixture SHA-256, Ghidra 12.1.4 PUBLIC release, synthetic-headless evidence classification, PASS/FAIL, failure reason and process exit. Both normal and timeout/launch-error paths persist machine-readable verdicts; existing text evidence and fail-closed marker checks remain in place. A mock-headless regression exercises successful, nonzero-exit and duplicate-path cases. This is **source candidate only**: no Java 21 test execution, Java 25 build, genuine isolated Ghidra 12.1.4 PUBLIC or GUI PASS has been observed on this branch. The report is a checkpoint aid, not independent proof of actual MCU execution, active MM/VBR/ISR or formal GA-12 acceptance. Review and exact-head CI are mandatory before integration.

## GA-01/11 — 2026-11-17: runtime decoder provenance integrated (PR #337)

PR [#337](https://github.com/bogkom/GhidrAssist/pull/337) merged into `master` as squash `e92db9b5f48c50f139cffdc3d8c73590ed7afa99` from exact tested PR head `68cbd4f4c08bbb106dfae11630ddfc44e3a108e1`. [Actions 44021143223](https://github.com/bogkom/GhidrAssist/actions/runs/44021143223) completed SUCCESS for Java 21 static-correlation and genuine isolated Ghidra 12.1.4 PUBLIC CPU32 headless on Java 25, including the `Verify runtime decoder class came from exact installed extension` gate. [Actions 44021143019](https://github.com/bogkom/GhidrAssist/actions/runs/44021143019) completed SUCCESS for hardware-script compilation against Ghidra API. The runtime CodeSource JAR gate compares installed bytes to the exact built extension ZIP member and checks the decoder class is present. These are job-level SUCCESS results, not independent reproduction of each archived log assertion. This closes the runtime-class-origin integration gap, **not** formal GA-01/02/03/11 completion. Further RESET/CALL/alias/SIMCR/MM/VBR/ISR acceptance remains subject to the roadmap's distinct criteria; static reachability is not execution and neither source writes nor MOVEC prove active hardware state.

## GA-01/11 — 2026-11-17: remove post-uploader YAML corruption (PR #337)

The PR workflow still contained an unindented duplicated Python tail after the final artifact uploader, despite earlier repair checkpoints. Commit `6bc0d508220c785b9e0b93ff0aaec892225d24d7` removes that trailing fragment; commit `816f708286f7799546c4075030b2d5f9ec65f032` adds a source regression requiring the evidence uploader to be the final workflow step. This is a candidate fix only. Java 21 source regressions, Java 25 full build, real isolated Ghidra 12.1.4 PUBLIC CPU32 verification and `GA01_RUNTIME_CLASS_ORIGIN_PASS` must be observed on the updated checkout before review and merge. No formal GA-01/02/03/11 completion or active MM/VBR/ISR claim.

## GA-01/11 — 2026-11-17: genuine runtime witness log-format repair (PR #337)

[Actions 43999580130](https://github.com/bogkom/GhidrAssist/actions/runs/43999580130) on PR merge checkout `47df53f82fa0ee192ba991f5a4ea518bc56aa385` completed the actual isolated CPU32 Ghidra 12.1.4 PUBLIC verification (`sites=2 positive=2 negative=4 recovery=2`) but **failed** the runtime class-origin gate: the evidence line begins `INFO  GA18VerifyDecodedEffectSites.java> GA01_RUNTIME_DECODER_JAR=`, whereas the matcher expected a bare marker. Separately, the Java 21 static job failed on a source regression accidentally looking for literal backslash-n rather than the actual heredoc line break. Commits `1caa14d3f90924add18aba2045eb191129effadb` and `a1522dfc0bab81959e373835a4fa9e330237dd79` repair the script-specific log matcher, reject unrelated/bare witnesses, and execute the heredoc boundary assertion. **Candidate only** until new exact-head Actions show Java 21, Java 25 full extension build, actual Ghidra and runtime JAR provenance PASS. GA-01/02/03/11 remain PARTIAL; static evidence does not prove executed MMIO or active MM/VBR/ISR.

## GA-01/11 — 2026-11-17: restore executable runtime CodeSource gate (PR #337)

The prior branch workflow contained a truncated Python regex, an artifact uploader embedded before the heredoc terminator, and duplicated trailing Python/uploader content. Commit `9273e0333e82bdeb45c3abf36f20d563b1f97e59` replaced the broken tail with one complete fail-closed runtime decoder JAR provenance check followed by one independent `if: always()` evidence upload. Commit `558f889618da37208e64ea63bc95fc482fe1826d` adds a source regression for heredoc closure and uploader placement. These are **unverified candidate changes** until exact-head Java 21, Java 25 build and genuine isolated Ghidra 12.1.4 PUBLIC execution complete. The source-level fixture and installed ZIP hash alone cannot establish the actual runtime-loaded decoder origin; GA-01/02/03/11 remain PARTIAL.

## GA-01/11 — 2026-11-16: post-merge runtime class-origin acceptance candidate

PR #336 was integrated as squash `d5b0bed8bd1982ecb09f88e3caaf8524f9304184` from tested head `3143c1f9d5da83a254c6447c265f5f9527231054`. Java 21 and genuine isolated CPU32 Ghidra 12.1.4 PUBLIC checks were reported SUCCESS, including two positive sites, four negative controls and two recovery stages. The installed extension ZIP member hashes were checked, but this alone did not attest the runtime-loaded decoder class.

The follow-up branch `work/ga01-runtime-class-origin-20261116` adds an independent runtime CodeSource witness for `HardwareGhidraEffectSiteDecoder` and a CI gate requiring its canonical JAR path to reside inside the disposable installed extension, match the exact built ZIP member bytes, and contain the decoder class. A missing, duplicate, external, non-JAR or mismatched witness fails closed. This is **candidate work**, not a runtime provenance PASS until genuine headless Actions complete on the exact new SHA. Java 21 source regressions and Java 25 extension build must also pass before review/merge. GA-01/02/03/11 remain PARTIAL; neither a decoded site nor CFG reachability establishes executed MMIO, active MM/VBR/ISR or physical chip-select mapping.

## GA-01/11 — 2026-11-16: authenticated genuine Ghidra release lookup (PR #336)

At exact head `28194752d5a6bc89156ffccc6bbed853dd557091`, [Actions run 43924692648](https://github.com/bogkom/GhidrAssist/actions/runs/43924692648) reported source-level Java 21 SUCCESS, but the genuine CPU32 job failed **before Ghidra download**: anonymous GitHub release API lookup returned HTTP 403 rate limit exceeded. This is infrastructure failure, not a decoder failure or CPU32 acceptance evidence. The existing workflow now uses the scoped `github.token` to authenticate the official NSA release metadata lookup while retaining exact 12.1.4 PUBLIC asset filtering; the source regression checks the authentication contract. Candidate commits `59de947efa307498f1d125f789205e71dee9f049` and `05d8030812b4596ae37cf64de16ffac588b4a0c2` require exact-head Actions and genuine isolated CPU32 positive/negative/recovery evidence before review or merge. No formal GA-01/02/03/11 PASS is claimed; static source evidence cannot prove executed writes, active MM/VBR/ISR or physical mapping.

## GA-01/11 — 2026-11-16: CPU32 acceptance witness matches decoder COPY shape (PR #336)

The genuine CPU32 verifier now requires a single non-null input with matching width for direct-memory COPY, aligning its positive witness with the production Listing decoder. Source-contract regression checks the same predicate. This prevents a malformed memory COPY from passing the fixture while the production decoder correctly reports UNKNOWN. These changes are **unverified candidates** until exact-head Java 21/25 Actions and genuine isolated Ghidra 12.1.4 PUBLIC positive/negative/recovery checks complete. Extension provenance and review remain mandatory; GA-01/02/03/11 remain PARTIAL. Static p-code evidence does not establish execution or active MM/VBR/ISR.

## GA-01/11 — 2026-11-16: malformed direct-memory COPY uncertainty (PR #336)

The Listing adapter now accepts CPU32 direct-memory p-code COPY as a write only when it has exactly one non-null input whose width equals a 1/2/4-byte memory output. Malformed COPY is UNKNOWN (incomplete), never a proven write or a clean negative. A Java 21 source-contract regression checks the guard. Commits `01fbfb99f56ed85444895e1e3738d5e5397731ee` and `e4b7f93ca01e65e5a743526ca520a39301c18808` are **unverified candidates**; actual CPU32 SLEIGH input widths must be checked in isolated Ghidra 12.1.4 PUBLIC before accepting this constraint. Exact-head Java 21/25 Actions, genuine positive/negative/recovery fixture, extension provenance and review remain required. GA-01/02/03/11 remain PARTIAL.

## GA-01/11 — 2026-11-16: CPU32 direct-memory COPY fixture contract (PR #336)

The genuine synthetic verifier now accepts a CPU32 p-code `COPY` witness only when its output is a memory-space word at the fixture's exact `0x00FFFA00` destination; arbitrary RAM `COPY` operations cannot satisfy the positive MOVE.W control. `STORE` remains an independently recognized p-code form. The Java 21 source regression now checks the target/width guard and matches the verifier's actual failure message, fixing a stale assertion that would otherwise fail CI. Candidate commits `c51caec02a072684b48609112d6e9e6403a77b07` and `8b3d56c6572c04cc0e864519037ca010c854c77c` are **not tested** at this checkpoint. Exact-head Java 21, Java 25 build, genuine Ghidra CPU32 positive/negative/recovery evidence, extension provenance and review are required before merge. GA-01/02/03/11 remain PARTIAL. Static source evidence is not executed MMIO, active VBR/ISR or physical mapping.

## GA-01/11 — 2026-11-16: genuine CPU32 failure witness expansion (PR #336)

Exact-head `d7c884a5086dfab96239a852c1b904014f699608` workflow run [43846767418](https://github.com/bogkom/GhidrAssist/actions/runs/43846767418) had source regression SUCCESS and genuine isolated CPU32 headless FAILURE. No genuine STORE acceptance is claimed. The verifier now records each p-code operation's mnemonic and output varnode address space, offset and size when the required STORE is absent; the source regression requires these diagnostics while preserving the fail-closed assertion. This distinguishes a potential direct memory-space COPY from an actual STORE without prematurely treating either as proven write evidence. Next: inspect the new genuine Ghidra log at the updated SHA, determine CPU32 semantics, implement and verify a bounded write-site classification with negative controls, then review and merge. GA-01/02/03/11 remain PARTIAL.

## GA-01/02/03/11 — 2026-11-16: genuine CPU32 acceptance CI candidate (PR #336)

The existing GA-01/02/03/11 workflow now includes an independent genuine Ghidra 12.1.4 PUBLIC headless job. It downloads the official release, builds the extension with Java 25 from the same checkout, installs the build in a disposable installation, runs the real CPU32 preparer/verifier and preserves the full evidence plus release/extension hashes. This closes the previous **workflow coverage gap**, not the formal acceptance requirement: the new job has not yet been observed to PASS, and extension loading/provenance must be checked in its actual logs. Java 21 source tests and mock-launcher tests remain separate. PR #336 is still a candidate; no merge or GA-01/02/03/11 formal PASS is claimed. Static Listing/CFG evidence never establishes executed writes, active SIMCR/MM, VBR/ISR or physical chip-select mapping.

## GA-01/02/03/11 — 2026-11-16: launch-error regression reaches intended failure path (PR #336 candidate)

Corrected a test fixture that encoded literal `\\n` in both `application.properties` and the fake executable shebang. Previously the release preflight rejected malformed metadata before the test could reach the intended missing-interpreter `OSError` and persisted FAIL verdict. The test now supplies valid release metadata and an actual invalid interpreter, with additional persisted-artifact checks for nonzero exit and timeout. Commits `85a6c3e`, `bb3e0f5` and fixture documentation are **unverified source changes**; no Java 21/25, genuine isolated Ghidra 12.1.4 PUBLIC run or formal GA acceptance is claimed. PR #336 remains a candidate; extension provenance, exact-head CI, genuine STORE/MOVEC positive/negative/recovery evidence and review remain required. GA-01/02/03/11 remain PARTIAL.

## GA-01/02/03/11 — 2026-11-16: PR #336 headless launch failure checkpoint

On the existing PR #336 branch, the isolated CPU32 runner now records a classified `GA01_CPU32_HEADLESS_FAIL launch_error=...` verdict in the exclusive evidence artifact if the headless executable cannot start, rather than losing the failure to an uncaught OSError. A missing-interpreter negative regression and fixture documentation were added. This is source-level evidence only; exact-head Java 21/25 Actions, real isolated Ghidra 12.1.4 PUBLIC STORE/MOVEC execution, installed-extension provenance, review and integration remain required. GA-01/02/03/11 remain PARTIAL. No static source evidence proves execution or active VBR/ISR.\n\n## GA-01/11 — 2026-11-16: persistent isolated CPU32 evidence artifact (PR #336 candidate)

The disposable headless runner now accepts an optional exclusive `--evidence-log` path and preserves the complete combined Ghidra output and final verdict outside its temporary project. A mock-launcher regression checks persisted PASS evidence and refuses overwriting an existing log. The acceptance document now consistently requires final `negative=4 recovery=2`, rather than treating intermediate recovery=1 as final. Commits through `b78a67324c96b2a1e7ae22d997726075610a80c8` are **unverified candidates**: no Java 21/25 or genuine Ghidra PASS is claimed. Extension artifact provenance, exact-head Actions, isolated Ghidra 12.1.4 PUBLIC execution and review remain mandatory. GA-01/02/03/11 remain PARTIAL.

## GA-01/11 — 2026-11-16: conflicting headless evidence rejected (PR #336 candidate)

The isolated runner now rejects additional contradictory preparer/verifier evidence lines even when one valid line of each type exists. A source-level mock-launcher negative regression checks both phases and differing counts. This is not real Ghidra evidence or formal acceptance. Exact-HEAD Java 21/25, genuine isolated Ghidra 12.1.4 PUBLIC CPU32 execution, extension provenance and review remain required; GA-01/02/03/11 stay PARTIAL.

## GA-01/11 — 2026-11-16: executable headless evidence-ordering regression (PR #336 candidate)

Fixed literal escaped `\\n` sequences in both `scripts/run-ga01-cpu32-headless.py` and `tests/test_ga01_cpu32_headless_runner.py`: they previously commented out the ordering gate and its reversed-order negative test. The runner now executes the exact preparer-before-verifier assertion; the regression actually invokes reversed output and adds a source guard against reintroducing escaped comments. Commits `f37ce21b7ba9db923fabcda1d11ef25e883e0bd7`, `25d0cc9ff97e721fe30b7a69915bfa76b98b3add`. This is a **candidate source fix**, not a genuine Ghidra PASS. Exact-head Java 21/25 CI, isolated Ghidra 12.1.4 PUBLIC positive/negative/recovery execution, extension provenance and review are mandatory before merge. GA-01/02/03/11 remain PARTIAL.

## GA-01/11 — 2026-11-16: headless evidence ordering gate (PR #336 candidate)

The isolated runner now requires the fixture-preparer PASS to precede the verifier PASS in the same process output. A negative mock regression rejects reversed order; fixture documentation records the contract. This is a source-only candidate, **not** genuine Ghidra execution evidence. Java 21/25 exact-head checks, isolated Ghidra 12.1.4 PUBLIC execution, extension provenance and review are still mandatory; GA-01/02/03/11 remain PARTIAL.

## GA-01/11 — 2026-11-15: pinned headless Ghidra release preflight (PR #336 candidate)

The isolated CPU32 runner now rejects absent or mismatched `Ghidra/application.properties` metadata before launching: exact `application.version=12.1.4` and `application.release.name=PUBLIC` are required. Mock-launcher regression covers valid and invalid release metadata; this is not a genuine Ghidra PASS or extension binary provenance attestation. Exact-head Java 21/25 CI, installed-extension verification, real isolated Ghidra run, review and integration remain mandatory. GA-01/02/03/11 remain PARTIAL.

## GA-01/11 — 2026-11-15: full Listing recovery acceptance (PR #336 candidate)

The disposable CPU32 verifier now checks both transitions: clearing decoded source instructions makes evidence incomplete, partial restoration retains independent STORE/MOVEC sites but remains incomplete, and restoration of the final MOVEQ must return to complete coverage with exactly two source sites. The fourth negative (remove sole function) still follows the full recovery. Updated marker: `GA18_DECODED_SITES_GHIDRA_PASS sites=2 positive=2 negative=4 recovery=2`. Source SHA, Java 21 regression, Java 25 build and genuine Ghidra 12.1.4 PUBLIC execution on the exact head are required before acceptance; no new PASS claimed.

## GA-01/11 — 2026-11-15: decoded-site recovery after Listing edits (PR #336 candidate)

The isolated synthetic CPU32 verifier now clears STORE and MOVEC source instructions, then re-disassembles both and requires both independently decoded sites to return, with the remaining undefined MOVEQ keeping the inventory incomplete. The headless runner requires `recovery=1`; source-level negative tests reject absent/false recovery markers. These are candidate source changes, **not** genuine Ghidra PASS. Exact-head Java 21, Java 25 Ghidra 12.1.4 PUBLIC build, isolated genuine headless positive/negative/recovery execution, extension provenance and review remain required. GA-01/02/03/11 remain PARTIAL; static sites do not prove execution or active MM/VBR/ISR.

## GA-01/11 — 2026-11-15: fourth negative control made executable (PR #336 candidate)

Fixed a literal escaped-newline sequence that had accidentally commented out the fourth genuine Ghidra verifier phase. The verifier now actually removes the sole synthetic function and requires an incomplete, empty decoded-site inventory. Added a Python source regression that refuses the escaped-newline regression and checks the executed assertion and expected marker. This is **not** a real Ghidra PASS: exact-head Java 21/25 Actions, isolated Ghidra 12.1.4 PUBLIC execution, extension provenance and review remain required. GA-01/02/03/11 remain PARTIAL; static decoded sites are not executed effects or active VBR/ISR.

## GA-01/11 — 2026-11-15: empty Ghidra function inventory fail-closed candidate

PR #336 extends the read-only decoder: a Program with zero recognized functions now yields `incomplete=true` instead of a misleading complete negative STORE/MOVEC inventory. The isolated synthetic CPU32 acceptance script removes its only function after three prior negative controls, asserts an empty site list and incomplete evidence, and requires `negative=4` in the headless marker. Runner contract and fixture documentation were updated. **Candidate only** until exact-head Java 21, Java 25 Ghidra 12.1.4 PUBLIC build, genuine synthetic Ghidra execution and review; no runtime execution or active VBR/ISR is inferred. GA-01/02/03/11 remain PARTIAL.

## GA-01/11 — 2026-11-15: distinct decoded coverage and missing MOVEC negative gate (PR #336 candidate)

The Listing decoder now counts **unique decoded address coverage** per function rather than summed instruction lengths, and rejects overlapping instructions that could otherwise conceal undefined gaps. The genuine isolated CPU32 verifier adds a second negative phase clearing MOVEC-to-VBR at 0x108: the decoder must remain incomplete, retain the independently decoded STORE at 0x100 and never report the cleared MOVEC site. This is a source/fixture change, **not a Ghidra test PASS**. Exact-head Java 21 regressions, Java 25 extension build, real isolated CPU32 positive/negative execution, installed-extension provenance and review are required before merging PR #336. GA-01/02/03/11 remain PARTIAL; static evidence does not establish execution, active MM/VBR/ISR or physical mapping.

## GA-01/11 — 2026-11-15: PR #336 undefined-code completeness candidate\n\nThe Ghidra Listing adapter now compares decoded instruction-byte coverage with each function body's address count. Undefined/data bytes, partial disassembly or skipped instructions set `incomplete` rather than allowing a false complete negative inventory. The isolated CPU32 verifier adds a real-Ghidra negative phase that clears the synthetic MOVEQ instruction and requires incomplete evidence while preserving the observed STORE. Candidate commits `b3173eb` and `b0bb740`; exact-head Java 21/25 CI and genuine Ghidra execution of this phase remain **unverified**, so no formal PASS or merge is claimed. Static evidence never proves execution, active VBR/ISR, SIMCR/MM or physical mapping.\n\n## GA-01/02/03/11 — 2026-11-15: CPU32 headless raw-import gate (PR #336 candidate)

The isolated CPU32 runner now supplies `-noanalysis` to prevent Ghidra headless from automatically disassembling the raw binary before `GA18PrepareDecodedEffectSites.java` checks that the program has no instructions or functions. Added a source-level launcher regression inspecting real argv, CPU32 language/base, loader, `-noanalysis`, and preparer/verifier ordering; updated fixture instructions. These are **unverified candidate changes** until exact-head Actions and genuine isolated Ghidra execution; mock launcher tests are not Ghidra evidence. Java 21 regression, Java 25 extension build, authentic STORE/MOVEC positive and negative decoder checks, review and integration remain mandatory. No runtime execution, active VBR/ISR, SIMCR/MM state or physical mapping is inferred. GA-01/02/03/11 remain PARTIAL.

## GA-01/02/03/11 — 2026-11-15: bounded genuine headless acceptance (PR #336 candidate)

The disposable CPU32 headless runner now bounds the Ghidra subprocess to 600 seconds by default (configurable 1–3600) and fails closed on timeout, including partial PASS output. The source-level mock-launcher regression covers timeout and invalid limits; it is **not** genuine Ghidra decoder evidence. The `--source-sha` argument is not independently attested by the runner. Formal acceptance still requires exact-HEAD Java 21/25 Actions, a real installed-extension Ghidra 12.1.4 PUBLIC positive/negative run, recorded fixture and extension provenance, review and integration. GA-01/02/03/11 remain PARTIAL; static source is not runtime execution or active MM/VBR/ISR.

## GA-01/02/03/11 — 2026-11-15: isolated headless acceptance runner (PR #336 candidate)

Added `scripts/run-ga01-cpu32-headless.py` to create an ephemeral raw CPU32 fixture/project and invoke the existing preparer and genuine decoder verifier in one headless Ghidra process. The runner rejects missing/duplicate PASS markers, nonzero exits and error/exception diagnostics; `tests/test_ga01_cpu32_headless_runner.py` provides six positive/negative **mock-launcher** contract cases, not Ghidra decode evidence. The acceptance procedure now distinguishes mock launcher regression from genuine Ghidra 12.1.4 PUBLIC verification. Source commits `67a76892`, `43b4c66b`, `fba403b2` are candidates only: Java 21/25 exact-head CI, actual isolated headless CPU32 execution with matching installed extension, review and merge remain required. GA-01/02/03/11 remain PARTIAL. Decoded source does not prove execution, active VBR/ISR, SIMCR/MM latch or physical mapping.

## GA-01/02/03/11 — 2026-11-15: isolated Ghidra fixture bootstrap (PR #336 candidate)

Added `ghidra_scripts/GA18PrepareDecodedEffectSites.java` to make the existing 18-byte CPU32 acceptance fixture reproducible inside a disposable Ghidra program. It refuses incorrect bytes, CPU language, pre-existing functions/disassembly, and incorrect instruction lengths; it disassembles the four exact boundaries and creates a bounded function for `GA18VerifyDecodedEffectSites.java`. Updated the acceptance procedure to require both logs from the same isolated program. **No real Ghidra execution is claimed.** Required: Java 21/25 exact-HEAD CI, real Ghidra preparer + verifier PASS and negative evidence, review, integration. GA-01/02/03/11 remain PARTIAL. Static decoding is not execution or active MM/VBR/ISR.

## GA-01/02/03/11 — 2026-11-15: reproducible isolated CPU32 fixture input (PR #336 candidate)

Added `scripts/create-ga01-cpu32-decoder-fixture.py` to generate the exact 18-byte STORE/MOVEC-to-VBR/MOVEC-from-VBR/MOVEQ test binary with exclusive file creation and printed SHA-256. Wired a separate CI step to validate byte/PC offsets and reject overwrite, and linked the generator from the genuine Ghidra acceptance procedure. The generator and CI byte assertions **do not replace** actual Ghidra 12.1.4 PUBLIC CPU32 decode verification. Commit `9573d5d05f2488d11647fd71cebc19bf411404a9` is a candidate; exact-head Actions were not available at inspection. Required: execute `GA18VerifyDecodedEffectSites.java` in isolated Ghidra with the generated binary, record fixture hash and positive/negative decoder logs, verify Java 21/25 Actions, review and merge. GA-01/02/03/11 remain PARTIAL. Static decode does not imply execution, active VBR/ISR, SIMCR/MM state or physical mapping.

## GA-01/02/03/11 — 2026-11-15: real CPU32 decoded-site acceptance fixture (PR #336 candidate)

Added `ghidra_scripts/GA18VerifyDecodedEffectSites.java` and `docs/ga01-decoded-sites-cpu32-fixture.md` on the existing PR branch. The verifier requires a disposable CPU32 Ghidra 12.1.4 PUBLIC program with four independently decoded instructions: immediate-to-memory MOVE.W (positive p-code STORE), MOVEC D0,VBR (positive to-VBR), MOVEC VBR,D0 (negative), and MOVEQ D0 (negative). It checks Ghidra's actual operand direction and p-code before invoking the production decoder, then demands exactly two retained sites and a complete inventory. The Java 21 workflow path filters now track these fixture files. **This is a test implementation, not a test PASS.** Required before merge: run the real isolated fixture on the exact HEAD, capture positive/negative logs and fixture hash, exact-HEAD Java 21 and Java 25 CI, review. GA-01/02/03/11 remain PARTIAL; no runtime execution, active ISR/VBR or physical mapping is inferred.

## GA-01/02/03/11 — 2026-11-14: MOVEC operand-direction evidence (PR #336 candidate)

The Listing adapter now inspects **both** Ghidra-decoded MOVEC operands instead of inferring a VBR write from the last operand alone. A unique register source and unique VBR destination yield a static TO_VBR source candidate; VBR as source with another register destination is NOT_TO_VBR. Missing/multiple/non-register operands, invalid operand count and identical register operands are UNKNOWN and mark the scan incomplete, refusing the downstream RESET/CALL join. A separate pure Java 21 regression exercises positive, negative and ambiguous cases. This does **not** independently validate CPU32 Ghidra's actual operand order: the isolated genuine synthetic Ghidra 12.1.4 PUBLIC MOVEC-to/from-VBR and STORE fixture is still mandatory. Exact-head Java 21/25 CI, review and integration remain pending; GA-01/02/03/11 remain PARTIAL. Neither a decoded MOVEC nor a reachable CALL path proves active VBR/ISR or runtime execution.

## GA-01/02/03/11 — 2026-11-14: decoder ownership and bounded-work follow-up (PR #336)

On the existing PR #336 branch, the Ghidra Listing decoder now rejects ambiguous instruction-PC ownership across overlapping function bodies, rejects malformed MOVEC operand counts, and counts *all inspected instructions* against its 200,000-instruction work budget, including malformed/skipped records. Rejected or ambiguous evidence marks the scan incomplete; the downstream RESET-site join refuses incomplete scans. These are static read-only safeguards, not a proof of executed instructions, active VBR/ISR, SIMCR/MM state, or physical mapping. The previous head `38ee399a166c26629de52b2d2af8a23027e833e0` has 25/25 PR workflow SUCCESS; those results do not transfer to the new head. **Candidate only:** exact-new-head Java 21/25 Actions, independent synthetic Ghidra positive/negative STORE/MOVEC decoder evidence, review and merge are still required. GA-01/02/03/11 remain PARTIAL.

## GA-01/02/03/11 — 2026-11-14: fail-closed decoded operand evidence (candidate)

PR #336 now treats a null p-code operation as incomplete source evidence, and
MOVEC without a decoded destination register as incomplete rather than a
negative VBR finding. These cases must not silently produce a complete
RESET/CALL correlation. The operand-order assumption remains unverified until
an isolated CPU32 Ghidra fixture checks MOVEC-to-VBR and MOVEC-from-VBR
alongside memory STORE and register-only negatives. The change is a candidate,
not a claim of runtime execution, active VBR/ISR or formal GA acceptance.

## GA-01/02/03/11 — 2026-11-14: bounded decoded-site canonicalization (candidate)

PR #336 now sorts all decoded STORE/MOVEC site candidates before applying the
5000-site evidence cap. Previously, an incomplete inventory retained whichever
sites happened to arrive first from Listing traversal; it could therefore
expose different truncated evidence for the same source set. Regression cases
cover reversed input and a high-PC-first traversal. Omitted evidence still
marks the inventory incomplete and blocks RESET witness correlation. This is
source-level work only; exact-head Actions and isolated Ghidra positive/negative
decoder validation remain necessary before merge or formal acceptance.

## GA-01/02/03/11 — 2026-11-14: decoded-site integration follow-up (candidate)

PR #336 now exposes a read-only Ghidra Program-to-RESET-witness correlation
entry point, using the independently decoded instruction PCs and the existing
bounded fail-closed source join. The Listing traversal stops once the decode
budget is exhausted rather than continuing across further functions.
Additional Java 21 regressions verify order independence and the 5000-site
limit: omitted sites make the inventory incomplete and prohibit correlation.
These changes do not independently verify Ghidra's MOVEC operand ordering or
p-code STORE interpretation. Exact-head Java 21 and Java 25 CI, a real
isolated synthetic Ghidra positive/negative decoder fixture, review and
merge remain mandatory. No runtime execution, active VBR/ISR or physical
mapping is inferred.

## GA-01/02/03/11 — 2026-11-14: independently decoded instruction-site inventory (candidate)

Branch `work/ga01-11-ghidra-decoded-sites-20261114` introduces a read-only
Ghidra Listing adapter that walks recognized functions, obtains actual
instruction PCs, classifies memory writes using p-code STORE and MOVEC-to-VBR
only when the decoded destination register is VBR. A separate Java 21
bounded source inventory sorts sites deterministically and refuses duplicate
PCs, invalid coordinates and incomplete/omitted decoding before joining
to RESET CALL witnesses. Source regressions cover STORE, MOVEC, dual-effect,
ordering, missing source evidence, invalid PC, duplicate and immutability.
The extraction is static: decoded STORE is not executed STORE, MOVEC-to-VBR
is not active VBR or ISR, and no physical mapping is inferred.

**Candidate, not accepted:** exact-head Java 21 Actions, Java 25 full
Ghidra 12.1.4 PUBLIC build, real isolated synthetic Ghidra decoder fixture,
review and merge are required. A Ghidra fixture must independently verify
both positive p-code STORE and MOVEC/VBR and negative register-only/non-VBR
instructions. The adapter does not claim formal GA-01/02/03/11 completion.

## GA-01/02/03/11 — 2026-11-14: PR #335 integrated

PR [#335](https://github.com/bogkom/GhidrAssist/pull/335) merged from exact tested head `04390ee9f6a3e0818a17730da2f9e86e495fa504` as squash `62d971e2f0ab700ba2058b123d1f56329e922297`. The 25 PR-triggered workflow runs reported completed SUCCESS, including Java 21 vector-source regression, extension integration build and isolated synthetic Ghidra workflows. Reviewed four-file patch, no unresolved inline threads, branch was 5 commits ahead and 0 behind `master`. Integration provides bounded static instruction-PC site join to RESET CALL witness chains; source instruction PCs are externally supplied, not independently decoded by this feature. Static reachability is not runtime execution or active VBR/ISR. GA-01/02/03/11 remain PARTIAL; next functional gate: independently extract typed STORE/MOVEC instruction sites from Ghidra and connect to the join, with negative evidence and exact-SHA isolated Ghidra tests.

## GA-01/02/03/11 — 2026-11-14: RESET instruction-site source join (historical candidate)

Branch `work/ga01-11-reset-site-provenance-20261114` adds a read-only, bounded
join of separately observed even instruction PCs (STORE versus MOVEC/VBR)
with exact-function-entry RESET direct-CALL chains. It refuses contradictory
node effect classification, duplicate/null sites, invalid coordinates and
mutable output. Disconnected known functions are NOT_OBSERVED only when
the RESET traversal is complete; incomplete frontiers remain UNKNOWN.
Unknown function inventory is reported independently. Java 21 source
regressions include positive, negative, reordered, incomplete and malformed
fixtures; the existing vector workflow now compiles and executes both
RESET witness and site regression classes. **Candidate, not accepted**:
exact-head Java 21 CI, Java 25 Ghidra 12.1.4 PUBLIC build, isolated synthetic
Ghidra acceptance, review and integration are pending. Input sites must
come from an independently authenticated instruction decoder; the join
alone does not extract source PCs or establish execution, active VBR/ISR,
SIMCR/MM latch or physical mapping. GA-01/02/03/11 remain PARTIAL.

## GA-01/02/03/11 — 2026-11-14: PR #334 integrated

PR [#334](https://github.com/bogkom/GhidrAssist/pull/334) merged from exact head `5004679ed10a4e68c5b614bd03f837d3dfcb04ee` at squash SHA `afe2ed68c85b47d346e74746ec38beb60a0d2e4f`. All 26 PR-triggered GitHub Actions workflow runs on that exact head completed SUCCESS, including extension integration and isolated synthetic Ghidra workflows. Reviewed read-only deterministic RESET-to-inspected-function STORE and MOVEC/VBR source paths, independent positive/negative source tests and immutable paths; no unresolved inline review threads. These are static candidate-function paths, not proof of executed STORE, active VBR/ISR, SIMCR/MM state or physical mapping. GA-01/02/03/11 remain PARTIAL pending site-level correlation and formal criteria. Historical candidate below retained for traceability.

## GA-01/02/03/11 — 2026-11-14: RESET-to-STORE/VBR source chains (candidate)

Branch `work/ga01-11-reset-effect-source-chains-20261114` extends the existing
bounded, read-only RESET direct-CALL witness with **separate inspected-function
chains** to source nodes containing possible memory STORE and MOVEC/VBR writes.
The chains reuse deterministic BFS parents and preserve independent STORE/VBR
classification, immutable evidence, alias handling and missing/unknown frontier
reporting. Positive and negative Java 21 source fixtures exercise distinct
effect nodes, graph ordering, absent effects and immutable paths. This is a
candidate, not a formal PASS: exact-head Java 21, Java 25 full Ghidra 12.1.4
PUBLIC build, genuine isolated synthetic Ghidra, review and integration remain
required. The evidence does **not** establish that a CALL, STORE, MOVEC or ISR
executed, that VBR was active, or that SIMCR/MM or physical mapping changed.
GA-01/02/03/11 remain PARTIAL.

## GA-01/02/03/11 — 2026-11-14: handler inventory negative-evidence candidate

Branch `work/ga01-11-handler-inventory-uncertainty-20261114` distinguishes an exact-entry vector handler absent from the supplied recognized function inventory (`UNKNOWN_HANDLER_NOT_IN_GRAPH`) from a handler recognized in that inventory but disconnected from a complete bounded RESET direct-CALL traversal (`NOT_OBSERVED_WITHIN_BOUND`). Incomplete traversal continues to take precedence (`UNKNOWN_FRONTIER`), while missing RESET and interior pointers retain their own statuses. This prevents reporting a missing analyzed function as a negative reachability finding. Positive/negative Java 21 source fixtures cover missing handlers, known disconnected handlers, cycles, and incomplete frontiers. Candidate only: exact-head Java 21, Java 25 Ghidra 12.1.4 PUBLIC build, isolated synthetic Ghidra, review and merge remain required. No execution, active VBR/ISR, or physical mapping is inferred. GA-01/02/03/11 remain PARTIAL.

## GA-01/02/03/11 — 2026-11-14: PR #332 integrated

PR [#332](https://github.com/bogkom/GhidrAssist/pull/332) merged on tested source SHA `10b495b9ad43a8827cd22be8df94bef463253909` (squash merge `667d809c9f51113d2c61a7f27083e914f5ca778e`). All 26 pull-request workflow runs returned SUCCESS on that SHA, including the extension integration workflow and synthetic Ghidra gates; these workflow results do not establish active runtime ISR/VBR. Review found no unresolved inline threads; merge was gated on exact head SHA. The bounded witness now reports inspected unresolved CALL source chains independently of uninspected graph frontiers. GA-01/02/03/11 remain PARTIAL pending remaining formal criteria. The candidate section below is retained as historical pre-merge evidence.

## GA-01/02/03/11 — 2026-11-14: unresolved CALL source provenance candidate

Branch `work/ga01-11-unresolved-call-provenance-20261114` extends the read-only bounded RESET-to-handler witness report with deterministic chains to **inspected function nodes reporting unresolved CALL flow**. These chains are separate from edges that cross the inspected graph/depth/node frontier; no unknown callee is invented. The report exposes unresolved source count and paths in Markdown while preserving the previous Report constructor. Source regressions cover multiple unresolved sources, complete graph negative control, unknown handler reachability, immutable paths and empty-chain refusal. This is a candidate pending exact-head Java 21, Java 25 Ghidra 12.1.4 PUBLIC build, genuine isolated synthetic Ghidra, review and merge. An unresolved source does not prove that a CALL executed or that VBR/ISR was active. GA-01/02/03/11 remain PARTIAL.

## GA-01/02/03/11 — 2026-11-14: exact-head CI diagnosis and deterministic witness follow-up

On candidate `0fc7c9181b0c7cd444958f8c3983eb3633548448`, GitHub Actions returned 22 successful and 4 failed workflows (26 total). Three Java 21 source jobs fail because their explicit `javac` source lists omit the newly required `HardwareResetHandlerWitness.java`; the vector correlation self-test also requires `HardwareResetHandlerWitnessSelfTest.java`. The fourth failure is a Java 25 Ghidra integration job at `buildModuleHelp`, requiring separate diagnosis. The extension integration build succeeded, but the candidate is **not accepted**. Existing workflows must include the new sources before review/merge; no prior PASS may be carried forward to the changed SHA.

Follow-up commits canonicalize direct CALL edge traversal by ascending function entry, so convergent equal-length shortest witnesses do not depend on input CALL ordering, and add adversarial source regressions for reordered edges and aliases. These are unverified source changes until exact-head Actions rerun. No runtime RESET, active VBR/ISR, or physical memory mapping is asserted. GA-01/02/03/11 remain PARTIAL.

## GA-01/02/03/11 — 2026-11-14: source-linked RESET-to-handler CALL witnesses (candidate)

Branch `work/ga01-11-reset-handler-witness-20261114` adds a read-only bounded BFS from a known RESET function entry
(maximum 8 CALL edges / 100 recognized function nodes). The new
`HardwareVectorResetCorrelation.inspectResetCallWitnesses` API returns
deterministic shortest direct-CALL function-entry chains for exact vector
handlers, preserves alias slots, excludes interior pointers, and distinguishes
a missing RESET root, uninspected CALL frontiers and targets not observed in
a complete bounded survey. The report explicitly labels static candidates:
reachable CFG does not mean executed ISR, and a MOVEC/VBR source does not
establish an active VBR. Positive/negative Java 21 source regressions cover
convergence, aliases, missing root/target, interior pointers, ordering and
invalid inputs. This is a candidate, NOT a formal PASS. Exact-head Java 21,
Java 25 full Ghidra 12.1.4 PUBLIC build, isolated synthetic Ghidra evidence,
review and merge remain required. GA-01/02/03/11 stay PARTIAL.

## GA-01/11 — 2026-11-14: PR #330 integrated checkpoint

PR [#330](https://github.com/bogkom/GhidrAssist/pull/330) was merged at `ad6339d3966b043a2028a25bb488c2b1dd3bf1d1` from exact candidate `03b934dd5a545f12a361ad36976a28935f938634`. The integrated read-only report distinguishes full-inventory static STORE and MOVEC/VBR candidate slots from unknown-evidence slots, including alias multiplicity and omission beyond the 64-row display cap. The candidate section below is historical pre-merge evidence; it does not override this integration record. Earlier run reported 26/26 successful Actions for the candidate; independently verified workflow/job evidence must remain attached to that SHA for formal acceptance. GA-01/11 remain PARTIAL: no proof of RESET execution, active VBR or executed ISR. Next functional package: source-linked RESET-to-handler call-path witnesses with explicit missing-target/frontier uncertainty, positive and negative isolated Ghidra fixtures, and exact-head Java 21/25/Actions review.

## GA-01/11 — 2026-11-14: full-inventory effect uncertainty (candidate)

Branch `work/ga01-11-full-effect-uncertainty-20261114` extends the bounded read-only vector/RESET inventory
with separate FULL unknown-evidence STORE and MOVEC/VBR slot counts, independent
of the 64-row display cap. Exact-entry aliases contribute one slot each while
sharing a handler audit; interior pointers never contribute to effect counts.
An unknown slot means a missing/unresolved or truncated static call subtree
without a positive candidate, not proof that the ISR has no effect. A positive
candidate and unknown slot are disjoint for each effect class. Legacy summary
constructors preserve UNKNOWN (-1) for uncomputed totals rather than guessing.
Java 21 regressions cover clipped aliases, positive and negative effects,
interior pointers, forged overlapping counts and legacy summaries. Exact SHA
Java 21, Java 25 Ghidra 12.1.4 PUBLIC build, isolated synthetic Ghidra and
review remain required; no PASS is claimed here. GA-01/11 remain PARTIAL.

## GA-01/11 — 2026-11-13: PR #329 integrated checkpoint

PR [#329](https://github.com/bogkom/GhidrAssist/pull/329) was merged at
`4865e1b8c21ffd6eeb3b3f346da171717c26faf2` from tested candidate
`16b0b8383e6e19d3fb6886f30759b69bc822b7f9` (26/26 GitHub Actions
SUCCESS). This closes only the RESET source-coordinate validation subpackage,
not the formal RESET/CALL/VBR/ISR criteria. GA-01/11 remain PARTIAL.

## GA-01/11 — 2026-11-13: RESET source membership coordinate gate (candidate)

The read-only vector/RESET correlation now rejects negative, odd, null and
out-of-unsigned-32-bit RESET visited-function coordinates before comparing
vector slots. A generic CPU32 aligned high address remains valid; the selected
MC68332 24-bit constraint is not incorrectly imposed on this generic source
report. Java 21 source regressions include adversarial coordinates and a
positive high-address control. This is only input-evidence validation: source
membership does not establish executed RESET, reachable branch feasibility,
active VBR/ISR or a physical memory map. Exact-head Java 21, Java 25 full
Ghidra 12.1.4 PUBLIC build, isolated synthetic Ghidra and review are required
before merge. GA-01/11 remain PARTIAL.

## GA-01/11 — 2026-11-13: PR #328 integrated checkpoint

PR [#328](https://github.com/bogkom/GhidrAssist/pull/328) merged into `master` at `435e98483356774296a3a83035c95a7b9bda2c02` from exact tested head `bdf08f4ea3a0c11b739241d2e98233eaa05131fb`. GitHub Actions reported 26/26 completed SUCCESS on that head, including the Java 21 vector/RESET source regressions, extension integration build, and isolated synthetic Ghidra workflows. No unresolved inline review threads were present. Full bounded STORE and MOVEC/VBR candidate slot totals now cover recognized exact-entry vectors beyond the displayed 64-row cap, reusing per-handler static audits and excluding interior pointers. The report still cannot establish executed ISR, active VBR or runtime memory mapping. GA-01 and GA-11 remain PARTIAL pending their remaining formal criteria; this checkpoint closes only the full-inventory effect-count subpackage.

## GA-01/11 — 2026-11-13: full-vector effects regression checkpoint

PR #328 now includes Java 21 source-level positive/negative fixtures for
full STORE and MOVEC/VBR candidate counts, clipped alias inventories,
interior pointers, bounded no-candidate graphs, legacy UNKNOWN totals,
forged totals and null-row refusal. Exact-entry aliases are counted per
vector slot while their static call-effects audit is memoized per handler.
Displayed source witness paths remain capped; full numeric counts are not
per-vector execution evidence. Commit `035f99cc342e4bfb36b0187c55cda0a011a3ac37`
is an unverified candidate: exact-head Java 21, Java 25 Ghidra 12.1.4
PUBLIC build, isolated Ghidra CI and review are still required before
merge. GA-01/11 remain PARTIAL.

## GA-01/11 — 2026-11-13: full-vector static STORE/VBR evidence candidate

Branch `work/ga01-11-full-vector-effects-20261113` audits the entire bounded set of up to 254 recognized vector targets, not only the first 64 displayed rows. Exact-entry handlers share a revision-local memoized four-hop/100-node read-only call-effects audit. Full STORE and MOVEC/VBR candidate slot counts include repeated vector aliases but exclude interior pointers. Legacy caller-created summaries report full effect totals as UNKNOWN; candidate counts are static and neither absence nor presence establishes ISR execution or active VBR. Acceptance requires Java 21 source regressions, Java 25 Ghidra 12.1.4 PUBLIC build, isolated synthetic Ghidra evidence, review and exact-SHA CI before merge. GA-01/11 remain PARTIAL.

## GA-01/11 — 2026-11-13: full bounded vector alias totals (candidate)

Branch `work/ga01-11-full-vector-alias-totals-20261113` extends the vector/RESET report with full-inventory
`distinctExactHandlers` and `handlerAliasSlots` across all recognized
exact-entry pointers (up to 254), independently of the 64-row display cap.
Interior pointers are excluded from handler identities. Existing displayed-only
STORE/MOVEC counts and source paths remain explicitly display-limited; no
new transitive effects are inferred for omitted rows. A standalone source
regression checks truncation invariance, interior pointers, and contradictory
summary totals. CI Java 21, Java 25 Ghidra 12.1.4, isolated Ghidra and
review are required before merge. Static candidate counts are not runtime
ISR execution or active VBR evidence. GA-01/11 remain PARTIAL.

## GA-12/18 — 2026-11-13: observation provenance delta integrated

PR [#325](https://github.com/bogkom/GhidrAssist/pull/325) was integrated as
[`336570bdf88abc8357ecc615336dcb1a29248e7d`](https://github.com/bogkom/GhidrAssist/commit/336570bdf88abc8357ecc615336dcb1a29248e7d)
from tested candidate `79ad14598a58f1732b4ee701f621ba9bc18748b0`.
The read-only source-pair comparator now distinguishes observation provenance
changes (omitted sources, RESET status, stage epoch and incomplete coverage)
from pair-row and numeric coverage deltas. The corrected regression separates
provenance-only changes from coverage-incomplete transitions. Previously
reported exact-head checks: 6/6 GitHub Actions SUCCESS, including extension
build and isolated Ghidra/ReAct; these are CI evidence, not firmware execution.
This integration does not authorize Resume/Apply, prove MM/VBR/ISR activation,
or complete GA-12/18. Next acceptance should target independent cross-function
RESET/CALL/VBR evidence rather than additional metadata-only deltas.

## GA-12/18 — 2026-11-13: observation provenance delta acceptance in progress

PR #325 extends read-only offline/live source-pair comparison with
page-invariant observation changes (omissions, RESET recognition and
incompleteness, stage epoch, bounded completeness), separate from pair-row
changes and six numeric coverage counters. Exact-head CI on
`58368e4f70fb83c66cf011249f0ea638e5b1f0f0` found a deterministic
test-fixture error: `incomplete=True` changed the coverage-incomplete
boolean, contradicting a test expecting unchanged coverage. The fixture
was corrected to isolate omitted-source and RESET/stage transitions, and
a separate positive regression now explicitly verifies the coverage-
incomplete transition. Final exact-head Actions, Java 21/25, genuine
isolated Ghidra, review and merge remain required; no PASS is inferred
from the prior failing SHA. GA-12/18 remain PARTIAL. No runtime
execution, MM/VBR/ISR activation or Apply authority is claimed.

## GA-12/18 — 2026-11-12: integrated read-only live rebind of source-pair checkpoints

PR [#319](https://github.com/bogkom/GhidrAssist/pull/319) was squash-merged
at `f6e738bf7cad617ddf4b4e8bc562f93b884a484c` from exact candidate
`bb6a6c4bdb60f3d37ec5f7e98c33f85407b5d800`. Its `source-pairs-resume-check`
preflight authenticates a saved static JSR/MOVEC source-pair inventory,
re-reads every row through the current isolated CodeBrowser RPC, checks the
coverage counters and immutable generation through a terminal page, and
rejects mismatched or non-read-only evidence. It grants no execution, AI
resume, Apply or tool authority. Exact-head GitHub Actions passed **10/10**,
including the Java 25 Ghidra 12.1.4 PUBLIC build and real CodeBrowser
JSON-RPC/CLI acceptance; the source-pair Python regression passed **21/21**.
This is live evidence rebind only; GA-12/18 remain PARTIAL and cross-function
analysis provenance is still an independent requirement.

## GA-02/03/18 — 2026-11-12: public one-hop CALL source coordinate gate PASS

PR [#320](https://github.com/bogkom/GhidrAssist/pull/320) was squash-merged
as `64a6d303b1719fdee368bf228918c3121510f805` from exact tested candidate
`282f7a60a85e75fb1b9b45469767ffd615712254`. The candidate passed **56/56
exact-head GitHub Actions**; the merge commit passed **16/16** Actions. Public one-hop CALL
context, callee CFG, candidate and summary records reject odd/out-of-range
MC68332 source coordinates, malformed CFG PCs and contradictory candidate
or counter shapes. The live service omits invalid/out-of-scope CALL sites as
explicit incomplete coverage instead of aborting Analyze and validates
decoded callee successors before construction. Java 21 one-hop/two-hop
regressions, the Java 25 Ghidra 12.1.4 PUBLIC build, and genuine isolated
synthetic Ghidra workflows passed on the exact candidate. This prevents
forged typed source claims; it does not prove CALL execution, path
feasibility, MM latch, active ISR/VBR or physical bus mapping.
GA-02/03/18 remain PARTIAL.

## GA-02/03/18 — 2026-11-12: typed two-hop CALL evidence gate integrated

PR [#321](https://github.com/bogkom/GhidrAssist/pull/321) was squash-merged
as `83456deefc7ea1fa7af39cd418a2d65ffbd152eb` from exact tested head
`9318768798366636136cac8f4bd728592a27e4ef`. GitHub Actions passed
`27/27` on that head, including Java 21 one-hop/two-hop regressions, the
full Java 25 Ghidra 12.1.4 PUBLIC extension build, and genuine isolated
synthetic Ghidra tests. Public `Bridge`, `Candidate` and `Summary`
records reject invalid MC68332 source PCs, nested CALL/STORE coordinates,
CFG successors, MMIO addresses, register counts and contradictory omission
counters. This hardens typed evidence only; it does not prove CALL execution,
branch feasibility, MM latch, active ISR/VBR or physical bus mapping.
GA-02/03/18 remain PARTIAL.

## GA-01/11/18 — 2026-11-12: public RESET Vector eligibility integrated

PR [#314](https://github.com/bogkom/GhidrAssist/pull/314) was squash-merged
as `ada989aabbd1b140f86fe960d2bd618946287744` from tested head
`7b9d10f43310d769095f13a3985aa03b45e7e82b`. The exact head passed
`28/28` GitHub Actions; the merge commit passed `4/4`. The public
`sourceResetPcEligible` gate validates unsigned 32-bit source vector words,
non-null/non-erased aligned RESET PC and selected-MC68332 24-bit scope,
even for caller-created `Vector(valid=true)`. Generic CPU32 continues to
accept legitimate wide aligned source PCs. This is source eligibility, not
proof of executed RESET, MM latch, active ISR/VBR or physical mapping.
GA-01/11/18 remain PARTIAL; GA-14 deferred.

## GA-01/02/11/18 — 2026-11-12: RESET publication identity binding integrated

PR [#313](https://github.com/bogkom/GhidrAssist/pull/313) was squash-merged
as `b07bb4d51555fcbe82cff15ac77a1f56619e691f` from tested head
`ddae359f4ce8e26cd3791133c124a0214fbba262`. The exact head passed
`28/28` GitHub Actions; the merge commit passed `4/4`. The read-only
RESET Summary Markdown publisher rejects source-report coordinates outside
aligned CPU32 bounds, graphs attributed to a different vector/function
entry, and evidence chains that do not start at the published root. Missing
roots remain explicitly UNKNOWN rather than acquiring a guessed CALL graph.
This guards report attribution, not source authentication or executed RESET;
static CALL reachability does not prove executed MMIO, MM latch or active
VBR/ISR. GA-01/02/11/18 remain PARTIAL; GA-14 deferred.

## GA-01/02/11/18 — 2026-11-11: RESET public summary root coherence integrated

PR [#312](https://github.com/bogkom/GhidrAssist/pull/312) was squash-merged
as `31bc93631d64b98129db1ad9939287a7c27b7d54` from tested head
`02cf0b46c30bd37407c1aed30a22e5da415c3e63`. The exact head passed
`28/28` GitHub Actions; the merge commit passed `4/4`. The read-only
RESET static source Summary constructor rejects recognized roots with no
inspected function, missing-root reports without UNKNOWN, witness paths
longer than the inspected-function count, and multiple incompatible roots
in one published inventory. This is source-report consistency, not proof of
executed RESET, latched MM, active ISR/VBR or physical bus mapping.
GA-01/02/11/18 remain PARTIAL.

## GA-07/13/18 — 2026-11-11: imported CSV formula provenance

The read-only evidence CSV merger now rejects unescaped spreadsheet formula
prefixes in every decoded imported source cell, including Unicode Cf,
whitespace and leading TAB. CSV quoting is not a formula defense. The
existing serializer's apostrophe-prefixed cells remain accepted. Java21
adversarial regression fixtures are added; full Ghidra 12.1.4 PUBLIC/Java25
and real synthetic CI on exact SHA are mandatory before merge. This is not
Apply authorization or evidence of MCU execution.

## GA-07/13/18 — 2026-11-11: fail-closed source CSV record provenance

The read-only evidence CSV merger now rejects syntactically valid
14-column imported rows that impersonate MERGED_SITE, unbound-alias or
omitted-merged views, unknown record types, repeated/early omission markers,
and source STORE rows after CFG_PATH. Only canonical STORE*, CFG_PATH*,
optional terminal OMITTED_ROWS source ordering is accepted. The merged
report still cannot authorize Review/Apply, and this check is a schema
provenance gate, not a proof of hardware execution or source truth.
Java21 adversarial regressions and full Ghidra 12.1.4 PUBLIC/Java25
CI are required on the exact commit. GA-07/13/18 remain PARTIAL.

## GA-07/13 — 2026-11-11: total CSV row budget includes omission markers (pending CI)

The unified read-only hardware evidence CSV now reserves room for
OMITTED_MERGED_SITES whenever merged detail and unknown-alias summary
would exceed the 5000-row total cap. A source CSV already occupying all
5000 rows fails closed if new merged evidence cannot be represented with
an omission marker. The standalone serializer likewise reserves a row
for OMITTED_ROWS, preventing a 5001st record. Deterministic boundary
regressions check both paths. This is bounded export metadata only;
no hardware execution, physical map or Review/Apply is inferred.
GA-07/13 remain PARTIAL pending exact-SHA Java21, full Java25 Ghidra
12.1.4 PUBLIC build and real synthetic CI verification.

## GA-07/13 — 2026-11-11: bounded decoded upstream CSV cells (pending exact-SHA CI)

The unified read-only hardware evidence CSV parser now bounds each decoded
quoted cell to 513 UTF-16 units (512 serialized source units plus at most
one spreadsheet-formula escape apostrophe), including doubled quotes.
Previously a syntactically valid 14-column forged source row could carry
an arbitrarily large quoted cell even though the serializer clipped
individual source fields. Deterministic negative regressions cover both
plain and quote-escaped oversized cells while preserving existing source
row and 5000-row checks. This is an interchange-boundary refusal only:
no firmware execution, physical MMIO mapping or Review/Apply authority
is inferred. GA-07/13 remain PARTIAL until all roadmap acceptance criteria
are satisfied. Full Ghidra 12.1.4 PUBLIC/Java25 build and source-only
Java21 CI are required on the final PR SHA; no local Wyse/Precision tests.

## GA-02/03/18 — 2026-11-10: canonical signed MOVEQ post-return source constants

Previously, verified input-independent CPU32 CALL return registers only
accepted 6-byte MOVE.L/MOVEA.L immediate definitions. The strict
straight-line `RTS` and path-complete acyclic conditional-branch leaf
solvers now additionally accept 2-byte `MOVEQ #signed8,Dn` (D0–D7),
with exact 8-to-32-bit sign extension and no A-register shortcut. The
real Ghidra decoder admits valid four-byte `MOVEQ;RTS` functions while
rejecting wrong instruction lengths, RTE, non-canonical immediate data,
unmodeled register effects, nested calls and branch disagreement.
Java21 source tests and genuine isolated Ghidra 12.1.4 PUBLIC/Java25
headless `leaf-return` + `moveq-return` modes test source-only
candidate word `0xFF80` without claiming executed CALLs, MM latch,
physical mapping or Review/Apply. All GA-02/03/18 remain PARTIAL;
GA-14 deferred.

## GA-02/03/18 — 2026-11-10: source-only two-hop conditional-branch CFG coherence

The selected MC68332 outer CALL → intermediate single JSR/BSR → direct
leaf MMIO source pipeline now refuses fake bridge control flow even
when all supplied steps form a closed acyclic graph. Conditional Bcc
must have two distinct successors, unconditional BRA exactly one,
linear A/D instructions and NOP exactly one, RTS none and only
a real JSR/BSR can introduce the inner CALL barrier. Decoded source
coordinates are aligned MCU24, recursive/out-of-range cases are
rejected as incomplete rather than returning guessed evidence or
crashing the Ghidra report. Source regressions include forged CFGs,
missing fallthrough, hidden P-code register effects and a positive
convergent branch producing consistent source candidate words.
Independent Java21, Java25 Ghidra 12.1.4 PUBLIC extension build and
real isolated synthetic headless CI remain exact-SHA gates. This does
not prove branch feasibility, code execution, latched SIMCR/MM or
Review/Apply eligibility. GA-02/03/18 PARTIAL; GA-14 deferred.

## GA-06/18 — 2026-11-10: untrusted external profile Preview/Comparison constructor safety

The tab-delimited external MCU manifest parser is read-only and the
selected MC68332 device still requires explicit selection. Its public
Source/Module/Register/Field/Preview records now independently enforce the
same structured document, 4 KiB module aperture, aligned register ownership,
non-overlapping names/ranges/masks, row bounds and exact ambiguous-page
counts as parsing, so a direct Java record cannot falsely claim it passed
structural verification. The read-only cross-manifest Report bounds
source-difference evidence, detects duplicate/kind-mismatched findings and
reconciles retained plus omitted rows. It does **not** prove PDF bytes,
claimed SHA, physical bus map, real MCU identity or silicon differences.
Java21 adversarial source-only checks, Java25 full Ghidra 12.1.4 PUBLIC
build and synthetic CI on exact SHA required. GA-06/18 PARTIAL; GA-14
deferred. No importer, automatic Apply, host/Supervisor/firmware actions.

## GA-06/10/16/18 — 2026-11-10: exact publisher field-source report coherence

Read-only MC68332 source reports for (1) 15 SIMCR/SYNCR physical-page
**name tokens**, (2) 15 independently reviewed diagram bit positions
and (3) ten SYPCR/PICR/PITR excerpt citations now validate their
**public** Row/Report constructors. Selected-device metadata and
canonical reviewed identities/order are fixed; positive rows require
their exact in-range folio/mask/state and counters; SYPCR/PICR/PITR
positive excerpts must hash to their own bounded text rather than
accepting an arbitrary well-formed digest. Generic CPU32 never acquires
MC68332 publisher identity. Java21 adversarial regressions, independently
SHA-256-pinned 265-page publisher PDF extraction, full Ghidra 12.1.4
PUBLIC/Java25 build and synthetic headless CI are required at exact SHA.
Source text is untrusted without the separate publisher-byte job,
and this report consistency never proves instruction execution, MM,
VBR/ISR, physical bus mapping or Review/Apply authorization.
GA-06/10/16/18 PARTIAL; GA-14 deferred.

## GA-01/02/03/11/12/18 — 2026-11-10: typed RESET/indirect-JSR/MOVEC report coherence

The read-only selected-MC68332 same-function indirect JSR / SIMCR-MM
MAY / MOVEC-to-VBR publication now fail-closes its **public Pair and Result
constructors**, not only the source inventory builder. All displayed
function, JSR PC, computed target and MOVEC PC identifiers must be even,
bounded MCU24 source coordinates, and a JSR cannot share its decoded PC
with MOVEC. Public Result pages require exact inventory-product counts,
complete bounded offset/limit windows, exact cursor/has-more and omission
accounting, canonical nonduplicate source order, consistent same-PC
target/MM and MOVEC/base witnesses, disjoint JSR/MOVEC instruction sets,
and one RESET relation/incompleteness claim per function. Canonical pages
created by the actual static source solver are unchanged. Source-only
adversarial Java21 regressions, full Java25 Ghidra 12.1.4 PUBLIC build
and genuine isolated synthetic headless CI are required at exact commit.
This prevents forged/contradictory **public report claims**, but is not
source authentication, RESET instruction execution, latched SIMCR MM,
an active VBR/ISR or physical bus mapping. GA-01/02/03/11/12/18 PARTIAL;
GA-14 deferred.

## GA-08/12/13/18 — 2026-11-10: durable pointer datatype and first-use receipt v2

The previously live-checked Function-DB pointer DataType path/length and
first-use offset now persist inside the same native undoable rename
transaction as `GA13-POINTER-VARIABLE-2`. Cross-JVM read-only audit checks
both against the current Ghidra Program and labels mismatches
`TYPE_IDENTITY_CHANGED`. Existing `GA13-POINTER-VARIABLE-1` receipts
remain canonically readable but `LEGACY_TYPE_UNVERIFIED`, never silently
promoted to typed current approval. Audit CSV appends reviewed/current type
and first-use columns. This is a consistency/Undo safeguard, not
authentication or unattended Apply permission. Java21 source regressions,
full Java25 extension build and genuine isolated Ghidra 12.1.4 PUBLIC
headless tests are exact-SHA integration gates. GA-08/12/13/18 PARTIAL,
GA-14 deferred.

## GA-08/12/13/18 — 2026-11-10: exact live scoped-pointer datatype/first-use Review identity

The existing Ghidra Function-DB scoped pointer parameter/local Review now
captures the exact Ghidra datatype path/size and function-relative first-use
offset in addition to function entry, variable kind/ordinal/storage/name,
pointer flag and ABI auto/forced status. A changed pointee type or first-use
scope cannot be re-used as an old Apply proposal even if both remain pointers
at the same stack/register location. Historical 8-field source-only
observations remain inspectable but are explicitly **not** complete live
Apply identities; batch Apply rejects them before the native transaction.
The native all-or-nothing Apply rechecks typed provenance after each rename.
A real Ghidra 12.1.4 synthetic fixture rejects a forged type-only proposal
in a two-variable batch without a partial edit or receipt, then verifies
fresh Apply/Undo/Redo. The GA13-POINTER-VARIABLE-1 durable receipt schema
remains backward-compatible; it does *not* persist pointee datatype identity,
which remains an explicit separate cross-JVM audit improvement. Deterministic
Java21 source tests and complete Java25 extension/integration CI on exact
SHA remain mandatory. GA-08/12/13/18 PARTIAL; GA-14 deferred.

## GA-08/12/13/18 — 2026-11-10: typed scoped-pointer receipt and redo audit

The **existing** real Ghidra Function-DB pointer parameter/local Review→Apply→Undo
implementation (`HardwareScopedVariableService`) remains the only supported
mutation path. Its public GA-13 receipt audit now independently recomputes
each CURRENT_APPROVED_NAME state using exact saved option-key/function
identity, storage, import-source SHA-256 syntax, observed pointer data type,
USER_DEFINED SourceType and absence of ABI auto/forced parameter semantics.
Mixed, duplicate, reordered and direct caller-forged state inventories fail
closed; a generic CPU32 revision cannot certify MC68332 CSV. The native Apply
transaction re-resolves the pointer variable after setName and rolls back
the *entire* batch if the name, storage, type, SourceType or ABI status differs.
Receipt schema remains GA13-POINTER-VARIABLE-1 and native Undo/Redo preserves
its transactional association. Real isolated synthetic Ghidra exercises
Approve/Apply→Undo→Redo, plus deterministic Java21 negative source-policy
checks and complete Java25/Ghidra 12.1.4 PUBLIC CI. This does not infer
HighVariable identity from A-register activity, authenticate a person or
executable bytes, or authorize unattended pointer naming. GA-08/12/13/18
PARTIAL; GA-14 deferred.

## GA-08/12/13/18 — 2026-11-10: public persisted rename receipt state revalidation

Read-only saved function-rename audit snapshots now recompute every public
approval state from the actual saved GA-13 receipt, live function name,
current SourceType and full executable import identity. Callers cannot
construct forged `CURRENT_APPROVED_NAME` rows after a Program edit, source
change or `USER_DEFINED` classification loss. Public inventories require
strict function address order and no duplicates or missing rows. Generic
CPU32 revisions may not certify the selected MC68332 rename report in the
CSV fence; old unknown-source receipts remain inspectable as
`SOURCE_UNVERIFIED`. These are consistency checks, not an append-only Undo
log, author authentication or a new Apply permission. Deterministic Java21
regressions, full Java25/Ghidra 12.1.4 PUBLIC integration and real isolated
synthetic Ghidra Actions remain exact-HEAD gates. GA-08/12/13/18 PARTIAL;
GA-14 deferred.

## GA-08/12/13/18 — 2026-11-10: conflicting static write-site witnesses

The function naming proposal engine refuses to mark a role as REVIEW_REQUIRED
when the same static instruction PC in one function is claimed to write two
different hardware registers in a single source snapshot. This complements
existing function-name disagreement and Ghidra revision/transaction preflight:
no contradictory proposal can enter the explicit function-name Apply path.
The A-register role explorer likewise downgrades conflicting PC/register,
module/target or function-name observations to PATH_UNCERTAIN, with no
persistent variable/pointer rename (read-only evidence only). Exact duplicate
site witnesses remain deduplicated and a bounded 120,000-site limit prevents
unbounded grouping. Java21 synthetic adversarial self-tests, full Java25
Ghidra 12.1.4 PUBLIC extension build and isolated true synthetic Ghidra CI
are mandatory exact-SHA gates. Static PCs do not prove instruction execution
or runtime register lifetime. GA-08/12/13/18 PARTIAL; GA-14 deferred.

## GA-12/13/15/18 — 2026-11-10: historical Agentic row-source completeness

Historical Agentic checkpoints can no longer claim `complete=true` after
rehashing if a retained finding lacks a nonblank fact, source observation
or tool of origin. Live CLI capture independently downgrades successful-but-
uncited findings to INCOMPLETE; old archives with complete=false remain
read-only inspectable. Java same-Program Review drafts and cross-JVM
historical Review import enforce matching source attribution for every
retained row. These are integrity and Review-readiness checks, not source
authentication or resumable LLM sessions; Program fingerprint and new
Review/Apply authorization gates remain separate. Java/Python regressions,
full Ghidra 12.1.4 PUBLIC Java25 build and isolated synthetic CI are exact-
SHA merge requirements. GA-12/13/15/18 PARTIAL; GA-14 deferred.

## GA-12/13/15/18 — 2026-11-10: checkpoint source and export loss accounting

In-memory completed-function GA-12 checkpoint reuse now requires a nonblank,
non-`UNKNOWN` import identity and rejects forged control/format characters
in bounded source/language metadata. Weak source identity yields a cache miss,
not a successful fixed-point resume; an existing valid checkpoint is not
invalidated by such a failed query. The stronger on-disk full-input SHA-256
and Program binding remain independent authorization gates. GA-13 read-only
provenance CSV now emits explicit `TRUNCATED_SOURCE_ROWS` receipt whenever
any retained row lost source cell bytes, separately from `OMITTED_ROWS` after
the row count cap. Neither receipt grants Apply/Undo authority. Java21
negative regressions, full Java25/Ghidra 12.1.4 PUBLIC compile and genuine
isolated synthetic GitHub Actions are exact-SHA merge requirements.
GA-12/13/15/18 remain PARTIAL; GA-14 deferred.

## GA-06/15/16/18 — 2026-11-10: strict indexed PDF selected-result identity

The RAG PDF selected search result and reconstructed physical page must
both carry a full canonical index-time SHA-256, valid bounded path, and
bounded library identity without concealed control/format characters.
Equal-but-missing legacy metadata or a matching short placeholder digest
cannot allow a stale indexed source to be opened as a trustworthy match.
Cross-folio publisher citation groups use the same guard. This does not
substitute for independent current-file PDF-byte verification or manually
verified MC68332 edition/folio provenance. Java21 RAG regressions, Java25
full Ghidra 12.1.4 PUBLIC build and isolated synthetic CI are exact-SHA
gates; GA-06/15/16/18 remain PARTIAL, GA-14 deferred.
The GA-18 full extension build workflow now includes `src/main/java/ghidrassist/core/RAG*.java` and `src/test/java/ghidrassist/core/RAG*.java` in both push/PR filters; these RAG source changes previously triggered only narrower source tests and thus missed the mandatory full Ghidra compile. This is a CI coverage correction, not a host-runner/Supervisor restart.\n\n

## GA-06/10/15/16/18 — 2026-11-10: RAG source and Agentic completeness accounting

Reviewed MC68332UM field-excerpt public reports now bind every positive
candidate's SHA-256 to its actual bounded text, require the exact canonical
15-field list and count matching/omitted rows instead of trusting caller
supplied completeness counters. A generic CPU32 report may not inherit
MC68332 publisher field citations. Separately, the Agentic retained-findings
cache cannot certify a finished investigation as *complete* if any accepted
finding lacked its own evidence text or tool origin, even when that finding
was later pruned from the ranked cache. Clear begins a new evidence generation.
These are deterministic **source-claim consistency** gates; digest equality
is not independent PDF file authentication, and a sourced finding is not
proof of firmware execution. Java21 source tests, full Java25/Ghidra 12.1.4
PUBLIC build and isolated genuine synthetic CI are exact-SHA merge gates.
GA-06/10/15/16/18 remain PARTIAL; GA-14 deferred.

## GA-06/17/18 — 2026-11-10: bounded fail-closed source-profile structural audit

The standalone GA-06 profile metadata audit now rejects oversized raw
catalogs, names/modules with invalid identities, unaligned word/long
register sites and forged public citation coverage totals. All structural
findings, not only width/range collisions, make collisionFree() false;
missing PDF-page labels remain independently counted UNKNOWN and are
never reinterpreted as authenticated manual evidence. Deterministic
Java21 tests, full Java25/Ghidra 12.1.4 PUBLIC extension build and
real isolated synthetic CI are exact-SHA merge gates. No physical bus
mapping, MCU auto-identification, executed MMIO or production Apply is
inferred. GA-06/17/18 remain PARTIAL; GA-14 deferred.

## GA-06/10/16/18 — 2026-11-10: PDF folio and bitfield source-claim integrity

A coherent metadata-trust package rejects revision dates disguised as
printed PDF folios, checks public pagination classification against both
physical and printed page observations, and requires public decoded bitfield
reports to match static register word, width, mask inventory, untyped
remainder and one syntactically consistent physical PDF-page claim per
field. These are validation of *claims*, not authentication of a manual
edition/hash or observation of CPU execution, latched SIMCR MM or active
interrupts. Java21 regressions, full Java25 Ghidra 12.1.4 PUBLIC build and
real isolated synthetic Ghidra CI remain exact-HEAD gates. GA-06/10/16/18
are PARTIAL; GA-14 remains deferred.

## GA-01/02/03/11/18 — 2026-11-10: RESET/CALL public report source consistency

Generic CPU32 transitive CALL effect summaries now reject impossible zero-visit STORE/VBR findings, contradictory recursive/truncated flags, and typed witness chains whose observed prefixes exceed the inspected-node budget. Missing roots and skipped frontiers retain correct zero-visit and not-inspected semantics. RESET static flow reports validate visited node counts, typed evidence depth and chain endpoint syntax, source membership in the inspected function set, and duplicate evidence identities. Deterministic Java21 adversarial self-tests, full Java25/Ghidra 12.1.4 PUBLIC compilation and genuine isolated synthetic headless CI are merge requirements at exact SHA. Static candidates remain distinct from actual instruction execution, active ISR/VBR, latched MM, and physical mapping. GA-01/02/03/11/18 PARTIAL; GA-14 deferred.

## GA-01/02/03/11/18 — 2026-11-10: CPU32 source graph U32 address envelope

Both read-only transitive CALL source engines and RESET root/evidence\nvalidation enforce the unsigned
32-bit identity envelope before accepting function nodes, edges,
CALL-site instruction PCs, selected callers, explicit roots or typed
witness chains. The inclusive 0xFFFFFFFF boundary remains representable;
0x100000000 is rejected rather than printed as a plausible CPU32 source.
Device-specific MC68332 24-bit address interpretation remains independent.
Java21 adversarial boundary regression, full Java25/Ghidra 12.1.4 PUBLIC
build and isolated real synthetic Ghidra CI are required at exact SHA.
Static source membership is not execution, latched MM, active VBR/ISR or
physical mapping. GA-01/02/03/11/18 remain PARTIAL; GA-14 deferred.

## GA-02/03/15/18 — 2026-11-10: CALL-site SIMCR/MM source report integrity

The public transitive MM CALL-site source report now rejects fabricated
cross-target witness paths, impossible observed-chain versus inspected
function counts, zero-visit resolved evidence, malformed row inventory
and an unresolved computed CALL promoted into a known callee. Missing
roots and omitted frontier targets stay conservative UNKNOWN. Java21
regression, full Java25 Ghidra 12.1.4 PUBLIC extension compilation and
synthetic headless CI are exact-SHA gates. Read-only source evidence is
not actual execution, RESET sequencing, active ISR/VBR or latched MM.
GA-02/03/15/18 remain PARTIAL; GA-14 deferred.

## GA-02/03/11/18 — 2026-11-10: bounded MC68332 source witness visit coherence

Selected-MC68332 vector-handler SIMCR/MM source reporting now rejects
publicly constructed MAY/alias/inspected-unknown/cycle witnesses whose
function-chain prefixes cannot fit the claimed number of visited source
functions. Missing roots and pre-inspection batch cutoffs remain valid
zero-visit UNKNOWN results; explicitly skipped depth/node/batch targets
are never counted as visited. Deterministic Java21 adversarial tests,
Java25 full Ghidra 12.1.4 PUBLIC extension build and genuine synthetic
headless CI are exact-SHA merge gates. Static MAY is not executed MMIO,
latched SIMCR MM, an active VBR/ISR or proof of physical bus behavior.
GA-02/03/11/18 remain PARTIAL; GA-14 deferred.

## GA-01/02/03/11/18 — 2026-11-10: shared vector-handler provenance integrity

Both generic CPU32 STORE/MOVEC and selected-MC68332 SIMCR/MM source
correlation now reject inconsistent report rows for different vector
slots resolving to the same exact handler function. Canonical typed
source paths accept only 32-bit CPU32 function identifiers (eight hex
digits); this is NOT evidence of MCU24 physical addressing or active IRQ.
Deterministic Java21 contradictory-record and address-width tests, Java25
full Ghidra 12.1.4 PUBLIC build and genuine isolated synthetic headless CI
are exact-commit merge gates. Existing source-per-handler caching,
displayed-only counts, read-only behavior and RESET/MM evidence separation
are preserved. GA-01/02/03/11/18 remain PARTIAL; GA-14 deferred.

## GA-01/02/03/11/18 — 2026-11-10: fail-closed generic vector/RESET source reports

The generic 32-bit CPU32 vector/RESET report now validates bounded
source-only row identity, ordered vector slots, exact/interior population,
RESET shared/outside counters, and canonical rooted STORE/MOVEC/unknown/
frontier function witnesses before publishing Markdown. Null, malformed,
injected or contradictory user-constructed report cells fail closed.
Displayed-only STORE and MOVEC counts explicitly do not describe
undisplayed handlers. Legacy seven-field source constructors remain
compatible. The selected MC68332-only SIMCR/MM report is separate;
CPU32 32-bit candidate pointers do not inherit MCU24 hardware mapping.

Java21 deterministic adverse source regression, Java25 full Ghidra
12.1.4 PUBLIC extension compilation and isolated genuine synthetic
headless vector CI are exact-SHA integration gates. This does not prove
ISR firing, active VBR, RESET execution, SIMCR first write or bus mapping,
and it changes no Apply/Undo, original firmware, production project
or paused Wyse/Precision/Supervisor tests. See
[vector/RESET correlation](hardware-vector-reset-correlation.md).
GA-01/02/03/11/18 remain PARTIAL; GA-14 deferred.

## GA-01/02/03/11/18 — 2026-11-10: selected-MC68332 vector handler -> SIMCR/MM MAY roots

MC68332 exact-entry image-zero and candidate relocated MOVEC/VBR
vector handlers now have a separate **device-specific transitive
SIMCR/MM low-byte MAY** report. The former generic `memory STORE`
source correlation was insufficient to distinguish actual potential
SIMCR byte overlap from unrelated memory writes. The existing bounded
MM source solver now accepts exact function-entry roots directly
(`inspectRoots`) so no fake vector-to-handler CALL-site PC, runtime
ISR dispatch, or direct RESET graph edge is constructed. Repeated
vector slots share one root summary within this single Program analysis.

The added device-gated report names typed shortest source-function
chains for potential MM STORE, unknown alias/width, inspected missing
target/unknown flow, and independently skipped depth/node/batch
frontiers. It preserves the separate RESET reachability confidence
horizon, counts the full bounded exact/interior vector inventory,
inspects only capped displayed exact entries (32 image-zero/12 per
relocated source table), and rejects 32-bit CPU32 pointer reinterpretation
as a selected MC68332 24-bit vector target.

Generic CPU32 receives no device-specific MM status. Neither table
is established as active VBR; a potential MM STORE is not an executed
write or latched MM value. No ISR firing, physical bus/CS mapping,
Review/Apply/Undo authorization, original ECU411 source, or production
Ghidra project is modified. Java21 deterministic source regressions,
Java25 complete Ghidra 12.1.4 PUBLIC build and isolated genuine
synthetic headless image-zero/relocated gates are required on final
PR SHA. See [vector/RESET correlation](hardware-vector-reset-correlation.md).
GA-01/02/03/11/18 remain PARTIAL; GA-14 deferred.

## GA-01/02/03/11/18 — 2026-11-10: known CALL targets are not missing depth frontiers

The read-only bounded transitive SIMCR/MM and RESET direct-CALL analyzers
now distinguish an already-scheduled CALL target at the maximum traversal
depth from an actually uninspected target. A recognized recursive
backedge or convergent diamond edge may end at the depth boundary
without asserting a **false** `DEPTH_CUTOFF` or a falsely truncated
RESET graph. Cycle/unknown-control flags remain conservative; genuinely
unscheduled deeper functions still yield an explicit omitted frontier,
and a decoded direct CALL into a missing function remains observed
UNKNOWN rather than a silently closed negative. Generic STORE/MOVEC
solver parity is regression-tested.

The selected-MC68332 MOVEC/VBR table planner also rejects unbounded,
null, odd, negative and over-24-bit RESET source function identities
before assigning priority to source-image table candidates. No generic
CPU32-to-device 24-bit aliasing is inferred. These changes affect
source-evidence precision and validation only; no executable CALL or
RESET path, active MM latch, runtime VBR/IRQ, physical map, new
Review/Apply authority, user program mutation or Supervisor host
test is inferred. Java21 deterministic regressions and Java25 full
Ghidra 12.1.4 PUBLIC isolated synthetic CI are exact-SHA merge gates.
See [interprocedural MM sources](hardware-interprocedural-mm-source-witnesses.md)
and [relocated VBR sources](hardware-relocated-vbr-source-candidates.md).
GA-01/02/03/11/18 remain PARTIAL; GA-14 deferred.

## GA-01/02/03/11/18 — 2026-11-10: shortest typed vector-handler STORE and MOVEC CALL witnesses

The bounded read-only `HardwareCallEffects` BFS now retains **typed
shortest function-entry source chains** for generic P-code `MEMORY_STORE`
and CPU32 `MOVEC_VBR`, separately from actually observed
`UNKNOWN_FLOW`/`MISSING_TARGET` and a not-yet-visited
`DEPTH_CUTOFF`/`NODE_CUTOFF`. The original summary flags and public
`summarize` API are preserved. Vector/RESET correlation presents these
paths per exact-entry ISR candidate, with unchanged numeric counts,
an explicit unknown flag and per-report memoization. Interior vector
pointers never borrow complete-function evidence; display caps only
limit detailed per-handler source analysis, not input counts.

A **recognized source function** is not an executed handler; observed
direct-CALL graph reachability is not runtime feasibility. Missing
function definitions, unresolved indirect calls, recursion and bounded
depth/node frontiers remain uncertain. No latched SIMCR MM, active VBR,
actual interrupt, physical CS map or Ghidra write permission follows.
No durable source evidence is reused across Ghidra revisions.
Deterministic Java21 and full Java25 Ghidra 12.1.4 PUBLIC isolated
synthetic headless CI are exact-SHA merge gates. See
[vector/RESET source correlation](hardware-vector-reset-correlation.md).
GA-01/02/03/11/18 remain PARTIAL; GA-14 deferred.

## GA-12/15/18 — 2026-11-10: explicit Listing page anchor across UI navigation

Automation API v3 `listing.range` may use the active CodeBrowser cursor
only for its first read-only page. Previously a later page with a
matching Program revision but no address could silently reuse a
newly selected GUI cursor: CodeBrowser navigation does not increment
the Program modification number, so two adjacent pages could come
from different Listing ranges. The RPC server, underlying Listing
implementation and `ghidrassist-agent` CLI now require an explicit
first-page start address **and** the original Program revision for
every nonzero offset. First-page interactive navigation and explicit
same-start requests remain unchanged. `start`, `revision`,
`next_offset` and static-source warnings provide bounded pagination
coordinates but are not independently authenticated cross-request cursors.

Deterministic Python3 CLI negative tests reject absent/blank start and
absent revision before RPC; Java25 full Ghidra 12.1.4 PUBLIC extension
build and isolated synthetic headless integration are exact-SHA
integration gates. No executable CALL, MMIO/ISR execution, Review/
Apply/Undo authorization, Program writes, user profiles, OAuth, original
ECU411 firmware, or stopped Wyse/Precision/Supervisor tests are used.
See [Automation API v3](ga18-automation-api-v3.md).
GA-12/15/18 remain PARTIAL; GA-14 deferred.

## GA-01/02/03/11/18 — 2026-11-10: target-rooted computed JSR/MMIO chains and MOVEC identity gate

The byte-witnessed indirect CPU32 JSR -> SIMCR/MM MAY report now
publishes the shared solver's bounded, typed target-rooted function
witnesses for modeled MM sources, unknown STORE aliases, inspected
unknown-flow/missing-function sources, and separately uninspected
depth/node/batch frontiers. This closes a presentation/evidence gap
after the previous direct CALL-site dual-witness improvement: flags
alone masked the actual candidate origin and omission boundary.
The read-only report rejects a source witness rooted at a different
computed CALL target, repeated CALL PC, and unbounded result rows.
Cycles without a source witness remain explicitly uncertain.

The joint RESET/indirect-JSR/MOVEC same-function correlation now
also rejects the logically impossible reuse of a **single decoded
instruction PC** for both JSR and MOVEC, including at an on-demand
page beyond the first window and during immutable source-inventory
capture. This prevents internally inconsistent mixed source snapshots
from appearing as meaningful MM/VBR co-location.

No new direct CALL graph edges, actual RESET dispatch, executed STORE,
latched SIMCR MM, runtime VBR/ISR, physical CS map, Review/Apply/Undo
authorization or durable cross-JVM source publication is inferred.
Java21 deterministic positive/negative coverage for partial MM paths,
observed UNKNOWN vs skipped frontier, cross-target forgery, source
reordering and cross-kind PC identity; Java25 full Ghidra 12.1.4 PUBLIC
build and genuine isolated synthetic headless CI are merge gates.
See [indirect JSR source provenance](hardware-ga02-indirect-jsr-source-provenance.md)
and [CALL source witnesses](hardware-interprocedural-mm-source-witnesses.md).
GA-01/02/03/11/18 remain PARTIAL; GA-14 deferred.

## GA-08/13/18 — 2026-11-10: fail-closed executable digest in rename receipt audits

Both GA-08 pointer-variable and GA-13 function-rename **read-only**
Program Options audits now require two syntactically valid 64-hex
executable SHA-256 identifiers before classifying a saved approved
name as `CURRENT_APPROVED_NAME`. Identical malformed text, legacy
`UNKNOWN` (including lowercase) or nonhex 64-character values
remain readable as records but result in `SOURCE_UNVERIFIED`;
different valid digests remain `SOURCE_CHANGED` and different-case
valid hex values may match. This corrects a false-confidence
classification; SHA metadata alone is NOT independent proof of file
bytes, author identity, unchanged analysis, Review/Apply authorization
or MCU hardware execution. Existing versioned schemas and native
Undo/Redo transactions are unchanged.

Regression spans the shared revision digest check, saved-function
read-only audit and scoped-variable receipt audit, including forged
same-text identities and positive valid matching hex. Java21
deterministic tests, Java25 Ghidra 12.1.4 PUBLIC full extension build
and genuine isolated synthetic Ghidra CI are mandatory before merge.
See [change provenance](hardware-change-provenance.md).
GA-08/13/18 remain PARTIAL; GA-14 deferred.

## GA-02/03/18 — 2026-11-10: separate observed-UNKNOWN and bounded frontier paths

CALL-site transitive SIMCR/MM reporting now distinguishes the shortest
**observed** unknown-flow or missing-function chain from the independently
bounded **uninspected** frontier chain. A depth/node/batch cutoff seen
while inspecting an earlier BFS sibling no longer hides a later,
shorter observed UNKNOWN candidate in the primary witness. The original
cutoff-only unknown-chain API remains compatible. Both witnesses retain
canonical traversal order, typed causes and conservative UNKNOWN/LIMITED
flags; no new graph edges, executed CALL/RESET assertions, active MM
latch, VBR/ISR activity, physical hardware map, database mutations or
checkpoint publication are inferred.

Java21 determinism/negative tests cover depth plus observed flow, missing
target plus cutoff, node cap plus observed UNKNOWN, reversed input order,
cutoff-only compatibility and forged contradictory evidence. Java25 full
Ghidra 12.1.4 PUBLIC extension build and synthetic headless GitHub Actions
remain required before merge. See
[interprocedural MM source witnesses](hardware-interprocedural-mm-source-witnesses.md).
GA-02/03/18 remain PARTIAL.

## GA-06/10/16/18 — 2026-11-10: ten immutable publisher D-10/D-11 excerpt SHA-256 references

On top of the new ten SYPCR/PICR/PITR source fields, the exact
publisher-hosted MC68332UM SHA-256/265-page PDF CI verified **10/10
full nearby heading-and-meaning excerpts** on physical PDF pages
224/D-10 and 225/D-11, and logged the ten independent excerpt
SHA-256 fingerprints (Actions run 42816712499, source SHA
`02d14ace320a159daecb24ec8237a365bba49d62`). The manually
reviewed fingerprints are now frozen in
`HardwareSimProtectionTimerPublisherPins` and verified on every
official PDF CI run. No automatic acceptance of changed PDF/excerpts.
The exact register mask/width checks remain separately validated
against the original diagrams and the already pinned Table D-2
physical register list.

`ga_mc68332_field_citations` now reports both the source's
**index-time excerpt SHA** and the **frozen publisher excerpt SHA**
and distinguishes `MATCHES_PINNED_EXCERPT` from textual candidates.
This still does **not** independently authenticate caller-supplied
RAG text, live local PDF bytes, physical MMIO, SYPCR first write,
active watchdog, PIT timer or ISR. No paused Wyse/Precision/Supervisor
workloads, real ECU411 firmware, user Ghidra projects or OAuth
data are touched. GA-06/10/16/18 remain PARTIAL, GA-14 deferred.

## GA-06/10/16/18 — 2026-11-10: ten MC68332 protection/periodic timer bitfields

The next MC68332-only source review expands beyond the previously verified
15 SIMCR/SYNCR bitfields: SYPCR (six 8-bit fields), PICR (three-bit
periodic interrupt level plus eight-bit vector), and PITR (timer
prescaler plus eight-bit modulus). All **10 new masks and their
source heading/meaning pairs** are independently correlated with the
reviewed MC68332UM Motorola 1995 diagrams, printed D-10/D-11,
**physical PDF pages 224/225**, while original register identities,
offsets and widths remain linked to the already checked Table D-2 on
physical PDF page 218. The same immutable 265-page official NXP PDF SHA
is checked in separate GitHub Actions before extracting any field source.
Historic D-5/D-6/D-7 15-field source evidence stays scoped separately.

Only complete static register-width literal values may be decoded, under
the explicitly selected MC68332 profile: SYPCR has a first-write
after-reset caveat, but neither actual write acceptance nor watchdog
function is proved; PICR/PITR candidates never prove active interrupt,
vector/ISR, timer frequency or hardware execution. No reset register
value is inferred, especially for MODCLK-dependent fields. SWSR
watchdog servicing remains an unproven source-side sequence.

The existing `ga_mc68332_field_citations` RAG tool additionally
accepts SYPCR/PICR/PITR through an exact two-folio Lucene snapshot,
requiring the original publisher SHA **at index time**. The warning
`INDEXED_TEXT_NOT_CURRENT_FILE_AUTHENTICATION` remains mandatory:
indexed text is not independent proof of current local PDF bytes.
Focused Java21 source-only negative tests, official SHA-pinned PDF CI,
full Ghidra 12.1.4 PUBLIC Java25 integration, and synthetic headless/GUI
CI are required before any merge. See
[bitfield source evidence](hardware-bitfield-evidence.md).
GA-06/10/16/18 remain PARTIAL; GA-14 deferred.

## GA-06/10/16/18 — 2026-11-10: independent publisher field-description excerpts and RAG binding

Beyond the already implemented NXP-hosted MC68332UM (Motorola 1995)
publisher PDF SHA-256, exact 265 pages, physical folios and independent
15-bitfield diagram-mask comparison, a new **independent source-content
cross-check** now binds all 15 reviewed SIMCR/SYNCR fields to their
**full printed heading and nearby explanatory paragraph fragment** on
the physically correct description folio D-5/219, D-6/220 or D-7/221.
The drawing/mask page is tracked separately from the prose page; short
MM/W/X/Y tokens alone can never pass. Fifteen reviewed original publisher
excerpt SHA-256 fingerprints are frozen in source and checked afresh in
the official PDF CI after downloading and verifying actual immutable
publisher bytes. No PDF content is uploaded to the repo or CI artifacts.

An explicitly invoked `ga_mc68332_field_citations` native tool obtains
all required indexed PDF pages in ONE Lucene snapshot, enforcing identical
source SHA/path/library and per-page text consistency before rendering
a bounded, read-only field citation. Users specify the concrete device
MC68332; generic CPU32/filename alone never selects registers. Every
citation distinguishes the index-time SHA, extracted passage SHA and
frozen publisher reference, including whether individual excerpts match
the independently reviewed source. These are **indexed-text comparisons**
and not cryptographic proof of current local PDF, the manual edition,
execution, active SIMCR MM latch, VBR/ISR or bus mapping. The existing
pre-open local file hash check is independent and unchanged.

Deterministic Java21 adversarial tests cover wrong description page,
heading, excerpt text, mask, distant phrase, unrecognized field, invalid
profile, stale page, cross-folio source SHA/path/library mixing, edition
pin mismatch and unbounded source input. Full Ghidra 12.1.4 PUBLIC Java25
extension build and isolated synthetic GUI/headless regressions are gated
before integration. See [bitfield source evidence](hardware-bitfield-evidence.md).
GA-06/10/16/18 remain PARTIAL; GA-14 deferred.

## GA-06/10/16/18 — 2026-11-10: indexed PDF digest and current-file RAG provenance

Existing GA-10/16 CI already pins publisher-hosted MC68332UM (Motorola 1995)
SHA-256 and checks exact physical PDF folios, source tokens, independently
reviewed SIMCR/SYNCR bitfield diagrams and MCU-specific SIM register tables.
This package closes the separate **runtime RAG provenance gap** rather than
duplicating official-PDF tests.

Both ordinary text and PDF imports now require identical **pre- and
post-extraction SHA-256 and file length**, before atomic Lucene replacement;
even the unchanged-file skip performs a second consistency check. An
interrupted extraction or modified input is a failed import rather than
a new digest with stale text.

Search results now propagate each Lucene source document's **index-time**
SHA-256, physical PDF page and file path. Full-page retrieval joins chunks
only when their page, digest, path, document type, source library and distinct
chunk IDs agree, with a bounded total text cap and fail-closed response to
conflicting/ambiguous metadata. Native RAG search/page results and GUI search-result panels identify the
pinned public MC68332UM bytes using the same reviewed SHA-256 constant as
the bitfield source ledger; any older/missing digest remains UNKNOWN. The
selected project's library scope is checked against the page's actual
Lucene snapshot, avoiding separate mutable metadata reads. GUI full-page
inspection additionally binds the result's **original** SHA, source path,
library and physical page to the current index snapshot, refusing stale
search hits after a document is reindexed or moved between libraries.

Before external source-page viewing, the current local PDF is streamed
and SHA-256 compared to the indexed bytes, with PDF-header, regular-file,
symlink, size and during-read replacement checks. A changed or unpinned
local file cannot be presented as the indexed citation; it requires reindex.
This is **not** an OS-atomic guarantee against changes after the check, and
a checksum or familiar filename does not prove edition, folio content,
hardware register semantics or a real MCU. Arbitrary indexed text remains
untrusted; profile/device selection remains explicit. No Ghidra writes,
Review/Apply/Undo changes, private firmware, user configuration mutation,
stopped local host tests or publication of PDF bytes.

Java21 deterministic regression covers changed/rewrapped/legacy digest,
cross-page and cross-library chunk mixing, duplicate IDs and bounded
source-file checks; Java25 complete Ghidra 12.1.4 PUBLIC extension build
and synthetic headless CI remain required. See
[RAG source integrity](hardware-rag-source-provenance.md).
GA-06/10/16/18 remain PARTIAL; GA-14 deferred.

# GhidrAssist — 18-track hardware-analysis development ledger

## GA-01/02/03/11/12/18 — 2026-11-10: fail-closed source inventory after disk CFG restart

The GA-12 aggregate CFG report retains exact Program/Listing/JAR input
fingerprints and a typed V2 JSR/MOVEC/RESET inventory, but the V2 envelope
checksum does **not** authenticate a source author or independently replay
instruction identities, indirect MAY-MM provenance, bounded RESET reachability
or MOVEC/VBR candidates after a JVM restart. A completed report was
previously restored into `GhidraHardwareFlowService.Report` with the stored
source inventory still attached, enabling revision-bound GUI/Automation API
source pagination as though those rows were freshly re-derived.

Now disk `load` calls a strict **CFG-only restoration projection**:
the completed, fingerprint-matching report and original safety/omission/RESET
flags remain reusable, but the stored typed source inventory is dropped from
the **active** report. A prominent notice distinguishes retained historical
Markdown from independently verified current Listing source. Automation
`source-pairs` pages remain `SOURCE_INVENTORY_NOT_RETAINED` until an explicit
checkpoint clear and fresh Analyze. Fresh in-memory source pages still use
the existing revision+epoch gate. Read-only sourced checkpoints do not grant
Review/Apply/Undo authority or imply actual MCU execution, latched SIMCR MM,
active VBR/ISR or a physical map.

The typed disk V2 decoder remains backwards compatible (V1 and V2); added
RESET-root consistency guards refuse a nonempty reset set without a
recognized root or a recognized root with no functions, even with recomputed
outer SHA-256. Java21 adversarial tests check complete, omitted/uncertain,
historic V1 and malformed rewrapped V2. The real Ghidra 12.1.4 PUBLIC Java25
multi-JVM synthetic restart regression must also verify that a byte-valid,
**correctly rehashed but falsified** JSR MAY-MM claim can be reused ONLY as
an aggregate CFG checkpoint, never as live source-page evidence. A full
fresh Analyze re-derives sources with the existing independent GA-12
per-function register/MMIO/VBR source checks. No original ECU411 firmware,
production project, profiles/OAuth or stopped Wyse/Precision tests are used.
GA-01/02/03/11/12/18 remain PARTIAL; GA-14 deferred.

## GA-02/03/18 — 2026-11-10: deterministic bounded interprocedural MM source witness paths

The shared `HardwareCallEffects.FunctionNode` also canonically sorts
direct target adjacency for both the generic static CALL-effect analysis
and RESET-rooted candidate paths. Reversed Ghidra reference enumeration
can no longer select a different subset under the same bounded node
budget or change the shortest convergent RESET witness. Duplicate edges
remain representable; canonical numerical order is NOT execution order.
The Java21 RESET and static CALL-effect tests now cover reversed inputs,
convergent paths, deterministic truncated subsets and positive uncapped
controls.

The read-only transitive CALL-site SIMCR/MM report now carries independently
typed **shortest function-only source witness chains** for positive modeled
SIMCR MM candidates, unknown STORE aliases and unknown control-flow or
uninspected graph frontiers. Canonical BFS target order makes the witnesses
stable across Ghidra reference-enumeration order, including converging
diamonds and finite node/edge/batch limits. Each frontier is explicitly
typed as missing function, depth cutoff, node cutoff or shared batch cutoff:
an uninspected callee is **never** presented as an observed STORE.
An unresolved indirect CALL or a cycle-only uncertainty does not fabricate
a callee chain; the original UNKNOWN/LIMITED/CYCLE flags remain decisive.

The source chain begins at the *called function*, not a CALL instruction
site, and cannot establish a feasible/executed RESET path, interprocedural
register transfer, actual SIMCR MM latch, VBR/ISR activity, or physical bus
mapping. The witness paths are read-only, in-memory, bounded by the existing
10,000-node per-source and 16,384-node batch caps and 32-edge traversal
depth. No Ghidra program/review/undo/durable checkpoint semantics change.

Java21 adversarial regression extends the existing GA-02/03 CALL-effect
self-test; full Ghidra 12.1.4 PUBLIC Java25 extension compilation and
actual synthetic Ghidra headless CI remain required. See
[bounded source witnesses](hardware-interprocedural-mm-source-witnesses.md).
GA-02/03/18 remain PARTIAL.

## GA-02/03/11/12/18 — 2026-11-10: independent MMIO/VBR/unknown-site CFG joins for durable evidence

Completed GA-12 per-function disk checkpoints now undergo an additional
**independent, bounded hardware-lattice source replay** on both `save`
and `load`. Following the already integrated exact Program/JAR/Step
hashes and independent predecessor **A/D register** join proof, this
pass derives tracked whole-16-bit MMIO register constants, candidate
VBR and source-uncertainty state at each reachable CFG node **without
feeding in any MMIO/VBR values claimed by the disk record**.

For a modeled MMIO STORE, the replay derives direct or indirect 24-bit
source address and 16-bit literal/known register value from the
independently verified A/D state. Any byte/word/long store clears
overlapping full-register constants; an unknown pointer or unknown
width drops the entire tracked MMIO lattice and records UNKNOWN store
provenance. Only a known, aligned 16-bit complete store to an explicitly
tracked target re-establishes the full-word value. `CALL_BARRIER`
clears MMIO/VBR state and preserves UNKNOWN call provenance, even when
strictly verified return-register constants are separately available.
`VBR_CONSTANT` and `VBR_FROM_REGISTER` update only candidate static
VBR observations.

At a CFG merge or loop back edge, conflicting/missing MMIO words
and VBR candidates collapse to UNKNOWN, the bounded count of **possible
SIMCR MM low-byte source writes** is joined as a min/max range, and
UNKNOWN CALL/STORE flags are merged conservatively with logical OR.
Every completed typed STORE/MOVEC snapshot's **post-instruction**
MMIO map and VBR, and **pre-instruction** candidate range and
unknown-source flags, must agree with these independently reconstructed
values. This blocks a fabricated partial CSBAR/MMIO constant, selected
VBR branch or first-SIMCR-site epoch even if an attacker recomputes
the outer SHA-256 of a key-matching disk envelope.

The replay uses at most the existing fixed-point iteration count and
3,000-Step/200,000-edge bounded source graph, plus a 262,144-total
active MMIO-cell cap. Oversized or nonconvergent audits fail closed to
cold analysis rather than using a dubious completed checkpoint.
Existing typed source bounds, `Review/Apply/Undo` authorization and
stale-Program/revision gates are unchanged. Incomplete intra-function
worklists remain **not publishable** as analysis evidence.

Two Java21 CI workflows now include a deterministic synthetic
adversarial suite: equal vs conflicting peripheral words on a diamond,
identical vs conflicting MOVEC/VBR branches, independent leaf CALL
return registers with MMIO/VBR state invalidation, unknown indirect
STORE, byte-overlapping 16-bit register, competing SIMCR source-site
counts, and cyclic VBR back-edge. Hostile checkpoints are saved inside
**correctly rehashed** exact project/CFG/JAR envelopes: rejected
`save` must preserve the valid slot, and `load` must refuse the
resealed lie. Full Ghidra 12.1.4 PUBLIC Java25 extension build and
real isolated synthetic headless regression are also mandatory.

These are **static candidate source** consistency facts only, not
proof that calls, writes, VBR or interrupts execute, that SIMCR MM
latched or that a physical memory map exists. Checksum integrity
does not authenticate an author; the pass does not independently
re-derive arbitrary actual MCU bus configuration. No ECU411 original
firmware, production Ghidra project, user profile/OAuth, or stopped
Wyse/Precision/Supervisor worker is accessed. GA-02/03/11/12/18
remain PARTIAL; GA-14 remains deferred.

## GA-02/03/12/18 — 2026-11-10: independent A/D register-join reconstruction before durable CFG publication

GA-12 completed per-function fixed-point checkpoints now receive a
**separate, bounded, register-only, source-derived fixed-point audit** on
both disk `save` and `load`. Starting at the source function entry
with unknown A/D registers, the verifier iteratively propagates
translated `SET_POINTER`, `COPY_POINTER`, partial-byte/word/long
`ADJUST_POINTER`, `CLOBBER_POINTER`, `CALL_BARRIER` with strictly
verified post-RTS register constants, and implicit source P-code
side-effect clobbers. At every directed CFG merge or back edge, only
constants **agreed by all observed source predecessors** survive;
unknown, missing or conflicting values collapse to UNKNOWN.

The verifier reconstructs **every** nonempty pre-instruction A/D
register map independently of the typed disk payload, compares it
exactly with `knownPointersAtEntry`, and respects the already bounded
3,000-Step CFG, source-edge limit and the completed result's maximum
fixed-point iteration count. No progress/partial checkpoint is upgraded
to completed evidence. A locally forged, **correctly rehashed**
checkpoint that invents a convergent A0/D0 source, keeps A0 across a
clobbered path, claims a register constant before it is defined, or
retains A0 through a loop back edge is now a cache miss; a rejected
`save` does not overwrite the last valid source. A matching diamond,
correct input-independent verified leaf return, or compatible loop
remains eligible for restart.

Independent Java21 regression covers conflicting/agreeing branch
joins, CALL return and pre-RTS register state, an A0-clobber fork,
converging D0 .B/.W arithmetic, a cyclic kill-and-join, valid
checkpoint roundtrip, and resealed false MMIO `0x40CA` witnesses
with exact project/CFG/JAR envelope keys. It runs in two distinct
GA-02/03 + GA-12 and GA-12 durable checkpoint Actions lanes.
Full Java25 Ghidra 12.1.4 PUBLIC extension build and actual isolated
synthetic Ghidra headless regression are required before merge.

This check **does not repeat the MMIO/VBR state solver** and does
not independently authenticate a checkpoint writer, prove execution
of an MCU path, bus mapping, an active MM latch or a VBR/ISR. Generic
source CPU32 and explicitly selected MC68332 profiles remain
separately bound by existing keys. Contextual one-hop CALL inputs
without a keyed caller are not eligible for disk-source publication:
the register replay starts from unknown entry values, avoiding false
cross-caller reuse. The accepted scope uses no ECU411 original
firmware, production Ghidra projects, user profiles, OAuth or stopped
Wyse/Precision/Supervisor process. GA-02/03/12/18 remain PARTIAL;
GA-14 remains deferred.

## GA-02/03/12/18 — 2026-11-10: source-equivalent value witnesses in durable CALL/CFG checkpoints

Beyond the already integrated exact Program/JAR/Step hashes, rooted CFG
reachability, site identity and bounded 24-bit value domains, the GA-12
**completed per-function** disk `save` and `load` paths now cross-check
each typed read-only MMIO/VBR snapshot's derived **values** against the
same translated CPU32 source `Step` and recorded pre-instruction
registers. For a direct STORE, its effective address must equal the
source literal modulo the modeled 24-bit address space. For an indirect
STORE, address derivation must match the known base, displacement and
optional signed 16-bit/32-bit index and scale; a missing source register
must not reappear as a concrete target. A 16-bit written word must be
exactly the source immediate or known D/A register low word, including
verified post-CALL return registers. No known-source register means
**UNKNOWN**, not a zero or fabricated SIMCR value. `MOVEC/VBR`
immediate and register-source snapshots must match their source base.

The bounded peripheral after-STORE lattice is also checked: all
retained full-register keys must be among the explicitly tracked source
targets; an unmodeled-width or unknown-pointer STORE must clear them.
Byte/long/spanning stores invalidate overlapped 16-bit register values.
Only a known, aligned, complete 16-bit tracked STORE can establish a
new register constant, and it must agree with the recorded source
word. This is **source-data consistency**, NOT proof that an MMIO
write occurred, MM latched, physical 24-bit bus mapping exists, or a
particular CALL/ISR/RESET path was executed.

The check is bounded and does **not** re-run the full CFG solver when
restoring a completed checkpoint. It can catch value-level lies that
pass an externally recomputed SHA-256 and the structural guards, but
the recorded predecessor register lattice and MMIO state from other
predecessors are not independently re-derived. Consequently neither
a completed checkpoint nor a partial intermediate worklist is treated
as authenticated proof of its writer or of full value-propagation
correctness. Partial worklists continue to be unpublishable until
normal solver convergence; the existing strict exact-input fingerprint,
typed bounds, rooted CFG and epoch/revision gates remain mandatory.

Deterministic Java 21 tests use only synthetic CPU32 source graphs
including indexed signed `D1.W * 2`, verified post-RTS `A0/D0`,
direct/unknown/partial MMIO STORE, `MOVEC` constant/register and
modulo-24 address wrap. Every hostile completed snapshot is written
inside a deliberately **rehashed, exact-key durable envelope** and
must fail `load` even with a valid checksum; a rejected `save`
must not overwrite prior valid evidence. Both the combined GA-02/03 +
GA-12 and durable per-function Java21 workflows run the adversarial
suite. GitHub Actions retains full Java25 Ghidra 12.1.4 PUBLIC
extension builds and actual isolated synthetic Ghidra headless
integration. No private ECU411 firmware, original Ghidra projects,
user profiles, OAuth, or stopped Wyse/Precision/Supervisor work
is involved. GA-02/03/12/18 remain PARTIAL; GA-14 deferred.

## GA-02/03/12/18 — 2026-11-10: deterministic bounded CALL source traversal and CFG-bound durable evidence

The read-only `HardwareInterproceduralMmEffects` solver now canonicalizes
each function's direct-CALL target adjacency by unsigned nonnegative
function entry before allocating its finite shared exploration budget.
Target duplicates remain representable but cannot consume extra unique
scheduled nodes. Previously the subset selected under an exhausted
node/edge budget could depend on incidental Ghidra reference enumeration:
a visible static SIMCR/MM MAY candidate might appear or disappear even
when the graph and maximum budget were identical. Canonical ordering makes
the bounded source inventory reproducible across insertion orders; its
sorted address priority does **not** assert caller invocation order,
branch feasibility, runtime SIMCR writes or active MM. Source nodes omitted
by the depth, function or batch limits are still `UNKNOWN/LIMITED`,
never negative hardware evidence.

GA-12 opt-in per-function durable fixed points and intermediate worklists
now undergo **independent semantic source-binding validation** after the
existing exact full-Program / Ghidra Listing / installed extension JAR
input fingerprint, deterministic Step hash, and disk envelope SHA-256
checks. This validates a bounded CFG rooted at the exact function entry
and the set of **statically source-reachable** instruction PCs.
Every decoded complete fixed point must match the number of reachable
source nodes, each STORE/VBR instruction's exact PC/kind/width/register,
the full set of reachable effect sites, pointer-state PCs, and the
24-bit modeled register/MMIO/VBR range. Each intermediate worklist node
and pending PC must also be a source-reachable CFG node, including when a
synthetic disconnected Step is present in the same function inventory.
Both `load` and `save` fail closed, so locally rehashed but semantically
contradictory records cannot masquerade as valid cross-JVM source evidence
or replace a valid disk slot. No `ObjectInputStream`, AI runtime model,
global database transaction, review token or new mutation API is added.

Java 21 deterministic regression covers reversed and duplicate CALL
target adjacency under a tight budget, positive/omitted MAY evidence,
cold versus resumed verified post-CALL register-to-MMIO paths,
correctly keyed durable restores and forged VBR-for-STORE, wrong width,
off-graph PC, disconnected graph node, impossible 24-bit register/MMIO,
and internally inconsistent reached-node counts. It also recomputes the
outer **valid** SHA-256 for deliberately inconsistent binary snapshots:
checksums prove integrity, **not** authorship or causal truth. Existing
GitHub Actions Java 25 full extension build and isolated synthetic Ghidra
12.1.4 PUBLIC headless tests remain the native integration gates.
Any native CFG changes occur only on generated synthetic data in CI;
no ECU411 firmware, original Ghidra projects, user profile, OAuth or
stopped Wyse/Precision/Supervisor process is involved. GA-02/03/12/18
remain PARTIAL and GA-14 remains deferred.

## GA-01/02/03/11/18 — 2026-11-10: MC68332-only RESET source address gate and independent initial SSP evidence

The existing static image-zero CPU32 RESET vector reader keeps its
legacy 32-bit PC interpretation when **generic CPU32** is selected.
With an **explicit MC68332** profile, an even decoded RESET PC above
`0x00FFFFFF` no longer automatically becomes a Ghidra RESET
function root or a direct-CALL / MMIO / MOVEC / ISR reachability
inventory. The complete high source value is preserved in the report
as **UNKNOWN RESET ROOT — SELECTED MC68332 24-BIT SOURCE BOUND**.
This is deliberately **not** silent `& 0xFFFFFF` address
normalization: physical alias/remapping and actual execution are
unknown. Normal 24-bit source-vector roots continue to work.

The **image-zero vector/ISR inventory** uses the same explicit
MC68332-only 24-bit scope as the previously verified relocated
VBR source-table scanner: a 32-bit pointer outside MCU24 remains
visible as `OUTSIDE_SELECTED_MCU24_RANGE` and is NOT upgraded
to a recognized handler, even if Ghidra maps a 32-bit CPU32
address. Generic CPU32 retains the wider source interpretation.
The pre-existing read-only `HardwareInterruptVectors` classification
is reused, rather than creating a second contradictory vector
counter. Source-only RESET reachability, VBR selection and any
ISR execution remain UNKNOWN.

The initial SSP is now separately classified as an **unsigned
32-bit source word**: null/erased, odd (a possible alignment
risk), aligned but memory-unverified, candidate one-past-the-24-bit
top (`0x01000000`, a potential downward-growing stack edge),
or outside selected MCU24 context. None of these categories
proves a mapped stack, a valid firmware image, RESET execution,
SIMCR/MM state or ISR activity. An anomalous SSP alone does
**not** discard a source-valid PC candidate. CPU32 generic
retains its wider addressing model.

Hardware sources: Motorola/Freescale `MC68332TS/D` Technical
Summary, **Rev. 2**, section 3.4.3, printed **page 27
(PDF page 27)** identifies `ADDR[23:0]`; section 3.4.11,
printed **page 29 (PDF page 29)** documents misaligned
word/long-word transfers. Original:
https://www.nxp.com/docs/en/data-sheet/MC68332TS.pdf .
The Motorola/Freescale `MC68332UM` User's Manual (1995/
Freescale 2004), sections 5.2 and 5.3, printed pp. 5-2
to 5-6, documents distinct 32-bit SSP/PC and CPU32 memory
model. Sources support **static constraints only**, not a
measurement of ECU wiring or runtime memory mapping.

Java21 deterministic regressions include a 32-bit high PC
distinguishing generic CPU32 from MC68332, erased/odd stack,
one-past device edge, wider stack context, and ordinary
MC68332 source. The existing genuine synthetic Ghidra
12.1.4 PUBLIC Java25 headless tests invoke the production
Analyze path for the normal RESET and image-zero vector inventory.
Two independent existing headless fixtures temporarily change only
their own synthetic vector high bytes: RESET PC source-root gating
and image-zero ISR vector 26 (`OUTSIDE` for selected MC68332
vs `UNMAPPED` for generic CPU32). Both restore original bytes
and retain the source-only guarantees. Full extension
build plus existing hardware source regressions remain
mandatory. No ECU411 firmware, original user Ghidra
projects, OAuth or stopped Wyse/Precision/Supervisor
workers are accessed. GA-01/02/03/11/18 remain PARTIAL;
GA-14 remains deferred.

## GA-18 — 2026-11-10: bounded Automation bearer-session and JSON-RPC wire identity

The external `ghidrassist-agent` now reads at most 16 KiB of its
locally selected JSON session receipt, rejects duplicate/Unicode-escaped
keys, malformed/noncanonical schema and port types (including Boolean,
floating-point and quoted ports), out-of-range port and malformed
Bearer token. Launcher-specific receipt metadata remains supported;
a locally edited receipt does **not** authorize writes, review
approval or model continuation. The active loopback JSON-RPC client
also rejects ambiguous duplicate response keys, non-finite JSON
numbers, non-object replies and responses >1 MiB, including valid
JSON followed by excessive trailing whitespace. Request JSON rejects
NaN at serialization instead of sending a nonstandard wire value.
The HTTP transport remains bound to `127.0.0.1` with existing Bearer
authentication; no remote endpoint is introduced.

The `ghidrassist-agent-start` launcher independently bounds and
checks existing session and readiness receipts (16 KiB), refuses
duplicate-key/NaN ambiguity, validates exact integer pid/port/schema
before trusting readiness and limits bootstrap RPC replies to 1 MiB.
The existing no-takeover policy for live processes, isolated
synthetic-only write consent and review-copy safeguards remain
unchanged. Strictness applies to local receipts and read-only wire
result interpretation; it does not create a new global Ghidra
transaction or prove that the remote process executed hardware code.

Python 3 tests exercise actual client/launcher modules with
deterministic synthetic receipts and mocked loopback HTTP, covering
valid minimal and extended sessions, duplicate escaped aliases,
malformed credentials and ports, overlong replies, nonfinite values,
and safe normal status. GitHub Actions runs these tests in the GA-18
launcher and GA-12/15 Agentic paths, plus complete Java25 Ghidra
12.1.4 PUBLIC extension and isolated actual synthetic CodeBrowser/
JSON-RPC regression triggered by changing the CLI. No original ECU411
firmware, user Ghidra projects, OAuth secrets or stopped
Wyse/Precision/Supervisor processes are accessed. GA-18 remains
PARTIAL; GA-14 remains deferred.

## GA-12/13/15/18 — 2026-11-10: unambiguous offline checkpoint JSON parsing

The previously merged offline provenance readers for four historical
checkpoint forms — bounded hardware source-pair inventory, single
hardware report, coherent three-format report set, and retained Agentic
evidence — now share a strict JSON decoder. At **every nesting level**
it rejects duplicated object keys (including a Unicode-escaped alias),
non-standard NaN/Infinity constants, floating exponents that overflow
to non-finite values, oversized integer/float tokens and malformed or
over-recursive input. Previously, Python's last-key-wins default could
accept a receipt containing contradictory serialized authority,
Program identity or completeness claims, **even with the exact
original SHA-256 unchanged** when the benign duplicate key was last.
This fix protects local historical evidence interpretation; it is not
a signature or source-authentication system.

Python3 adversarial tests capture actual CLI-written synthetic
checkpoints in all four formats, verify their unchanged compatibility,
then inject serialized duplicate authority/Program/completeness keys,
escaped aliases, rehashed NaN/Infinity and oversized ignored row
numbers. Both the GA-12 source/publication and GA-12/15 Agentic CI
lanes run the new tests, alongside the normal Java25 full extension
build and real Ghidra 12.1.4 PUBLIC synthetic CodeBrowser test triggered
by the CLI change. No production firmware, original user Program,
OAuth or stopped Wyse/Precision/Supervisor worker is involved.
GA-12/13/15/18 remain PARTIAL, GA-14 remains deferred.

## GA-08/12/15/18 — 2026-11-10: coherent three-report snapshots and Apply/Undo stale-token retirement

`analysis.report.manifest` is a new explicitly read-only,
empty-arguments-only Automation API v3 method. It reads a single
completed Ghidra Analyze state on the Swing EDT and emits one
versioned manifest for **all three** independent report products:
`markdown`, `config_csv` and `names_csv`. It binds exact Program
path, imported source SHA-256, Ghidra modification counter, opaque
analysis revision, selected CPU32/MC68332 profile and current GA-12
stage epoch to each format's own UUID generation, UTF-16 character
length and full UTF-8 SHA-256 digest. No server-side file write,
Analyze, Review, Apply or AI tool is performed by this query.

The external CLI supports:
`ghidrassist-agent report-set-checkpoint --output FILE --page-size N`
and offline
`ghidrassist-agent report-set-verify --input FILE`.
The capturing client compares the same manifest **before** fetching
all three formats and **after** a final terminal-page check for each.
Every intermediate HTTP page must match the manifest's Program,
revision, stage, profile, UUID and length. The concatenated content
for each section must independently match the manifest's UTF-8
SHA-256, with page offsets counted using Ghidra's UTF-16 units.
All three data sections and the read-only provenance are written
as **one** bounded, private, atomically published, SHA-256 checked
no-overwrite local JSON envelope. The total file cap is 7.5 MB.
No partial report-set file is published after failure. Offline
verification rejects missing formats, changed content, unknown
fields, incorrect counters and even locally rehashed forged Apply
or AI-resumption flags. SHA-256 proves file integrity, **not**
authenticated authorship or past firmware execution.

Automation API `hardware.apply.commit` and `hardware.apply.undo`
now also retire the completed hardware source/report epoch and
generation immediately after each successful synthetic/attested
working-copy mutation. Even if a Ghidra Undo/Redo transaction later
restores the original bytes or a revision-like value, an old report
cursor never becomes valid without a new explicit Analyze. This
does not add a Redo RPC or authorize new writes. Direct changes
from other Ghidra plugins still rely on the existing
Program/revision/stage-current checks.

The Java21 + Python3 deterministic regression covers an intentionally
mixed Analyze/Undo/Redo-like generation sequence, edits between
formats, changed identities and content, a transition after the
last body page, no-overwrite, truncated/forged reports and offline
verification. The real synthetic Ghidra 12.1.4 PUBLIC Java25
CodeBrowser/Xvfb + bearer JSON-RPC/CLI test publishes a three-format
read-only receipt, verifies it in an unrelated CLI process and
checks denial after Program switching, same-input reanalysis and
**actual safe Apply and Undo**. It does not claim that an actual
Ghidra Redo was exercised unless a separate native regression
explicitly confirms it. No original ECU411, user projects,
OAuth or stopped Wyse/Precision/Supervisor tests are touched.
GA-08/12/15/18 remain PARTIAL; GA-14 deferred.


## GA-08/12/15/18 — 2026-11-10: strict Review indices and atomic multi-page report receipts

Remaining mutating UI selectors `hardware.review.prepare`,
`hardware.apply.prepare` and `ui.table.select` now use one
**required** canonical, nonnegative JSON integer `row`/`index`
contract, with a conservative 0..4096 upper bound before accessing
Review, authorization or the Swing table. String-encoded numbers,
fractions, scientific notation, Boolean/null, containers, negative
values, 32-bit overflow and missing indices fail closed, before any
approval token can be minted. Target-specific list bounds and all
existing Review/Apply/Undo/copy authorization remain in force.
The CLI also preflights the same `--row` range.

The standalone `ghidrassist-agent report-checkpoint --output FILE
--format markdown|config_csv|names_csv --page-size N` now captures
a **complete read-only report**, not a resumable action, across many
real Automation API v3 `analysis.export` calls. It validates on
every page the exact scan UUID, opaque report revision, numeric
Ghidra Program revision, active project Program path, import SHA-256,
explicit CPU32/MC68332 profile, stage epoch, total UTF-16 code units,
page offsets, size and `more` flag. A final end-of-report request
with the same exact revision/generation refuses late Program change
or fresh Analyze before publication. Output is capped (1 MiB of
UTF-16 content, 2.5 MB encoded file), locally atomic, private,
SHA-256 integrity checked, and exclusive/no-overwrite. Failure or
stale evidence creates **no** final file. The separate offline
`report-checkpoint-verify --input FILE` checks field types,
complete/static-only scope, source counters and payload SHA; it
cannot authenticate historical author identity, AI state, Review
approval or Apply permission.

Deterministic Python 3 regression covers complete multi-page
capture, final sentinel, same-Program stale generation, changed
project identity/revision/epoch/content, incomplete pages, tampering,
forged authorization, UTF-16 and no-overwrite. CI's true Ghidra
12.1.4 PUBLIC Java25/Xvfb CodeBrowser/JSON-RPC suite adds 36
invalid `row`/`index` authenticated server requests and a real
native multi-page CLI report capture, offline verify after capture,
and duplicate-save rejection. Existing full Java25 extension,
Java21, GA-12 durable checkpoint and synthetic GUI workflows remain
required. This is **not** a global lock on Ghidra across separate
HTTP calls; the final cursor check protects observed changes up to
that check, not mutations after it. No private ECU411, production
Ghidra project/profile/OAuth or stopped Wyse/Precision/Supervisor
session is used. GA-08/12/15/18 remain PARTIAL; GA-14 deferred.


## GA-12/15/18 — 2026-11-09: typed page bounds and scan-bound hardware report exports

The Automation API v3 paginated endpoints now use one strict
`AutomationRpcPagination.pageInt` validator for both `offset` and
`limit` rather than Gson's permissive `getAsInt()`. Requests with
quoted numbers, fractions, exponent notation, Booleans, null,
containers, negative values, 32-bit overflow or an endpoint's own
page-size/offset budget are refused **before any Listing, ReAct,
Decompiler, MMIO, XREF, CALL path or hardware report read**. The
existing endpoint-specific limits (including Decompiler's legitimate
zero-length status probe) remain intact. An unbounded offset on a
cheap textual report is still limited to Java's nonnegative int range;
this does not authorize an unbounded response.

Hardware `analysis.report` and `analysis.export` now use separate,
ephemeral **UUID generations for each report format**, minted on
every completed Analyze even when imported firmware bytes and the
Ghidra modification number have not changed. Each first page
contains `revision`, `generation`, `stage_epoch`, `profile`,
`program_path`, `import_sha256` and the existing bounded static
content. For nonzero offsets the client must echo the EXACT previous
opaque revision as a JSON string and generation as a UUID string.
The GUI tab refuses different format, new scan, changed Program,
profile, source epoch, or stale revision before and after collecting
the read-only page. The CLI exposes
`--expected-report-revision` plus existing
`--expected-generation` for report/export follow-on pages.
The old unbound HTTP page continuation is intentionally refused;
initial offset-zero requests remain compatible.

The real Ghidra 12.1.4 PUBLIC / Java25 / Xvfb / Bearer JSON-RPC
CodeBrowser smoke tests perform hundreds of deterministic type/bounds
refusals across real paginated methods. They also verify end-of-report
pages with exact cursor, format isolation, source-pair bounds, and a
stale report refusal after Program switch and **fresh Analyze of the
same Program with the same revision**. The independent actual
synthetic CodeBrowser/Agentic test checks retained findings selector
bounds; full extension build, Java21 and ongoing CI remain required.
No user Program, private ECU411, OAuth or stopped local Wyse/Precision
and Supervisor workers participate. Static evidence is never actual
executed MM/VBR/ISR or Apply authorization. GA-12/15/18 remain
PARTIAL; GA-14 remains deferred.


## GA-12/15/18 — 2026-11-09: exact wire-format cursor identity for hardware and Agentic pagination

The pre-existing stage-epoch, active Program and findings-run guards
are preserved, but Automation API v3 now validates `expected_revision`,
`expected_program_revision` and `expected_findings_revision`
as **canonical, nonnegative, in-range, unquoted JSON integer numbers**.
Strings that resemble numbers, fractions, exponent representations,
Booleans, null, arrays, objects, leading zeros, negative values and
64-bit overflow do not silently coerce to a permitted Ghidra revision.
Hardware source-pair `expected_generation` and Agentic
`expected_run` must be genuine UUID-formatted JSON strings, rather
than arbitrary scalars or nonstring values.

For nonzero offsets, the actual HTTP Listing page requires the
prior Program revision; whole-function XREF pages require both
Program revision and function entry; hardware JSR/MOVEC pages
require revision and exact generation; Agentic findings pages require
Program revision, findings revision and exact run UUID. The CLI now
preflights the Listing/XREF requirements. The read-only Listing and
function-body XREF collectors verify the Program modification number
again **after** collecting page rows. Agentic likewise rechecks the
active Program/epoch after obtaining the retained page. A valid
cursor is NOT a completed analysis/Apply permission or a claim of
executed CALL/MM/VBR/ISR.

The real synthetic Ghidra 12.1.4 PUBLIC CodeBrowser/Bearer JSON-RPC
tests exercise dozens of negative requests across all four endpoints,
plus existing positive same-Program pagination, stale revisions,
different Program and stage-epoch invalidation. These are actual
production server requests, not a simulated HTTP validator.
Existing full Java25 extension builds, Java21 host assertions,
isolated CodeBrowser/Xvfb and GA-12 JVM restart regressions remain
the acceptance path. No private ECU411, original Ghidra projects,
OAuth or stopped Wyse/Precision/Supervisor workers. GA-12/15/18
remain PARTIAL, GA-14 deferred.


## GA-12/13/15/18 — 2026-11-09: strict JSON-RPC binding identity and late Program-session guard

The already merged GUI/API sidecar creation functionality from #259 is
hardened without changing its opt-in scope, bearer authentication,
synthetic/attested review-copy authorization, local-only destination
or Review/Apply separation. `agentic.review.binding.create` now requires
a **canonical, unquoted, nonnegative JSON integer** Program revision
in 64-bit range. JSON strings, fractions, exponent notation, negative,
Boolean, null, arrays, objects, leading zeros and overflow cannot be
coerced via Gson `getAsLong()`. The expected import identity must be
exactly 64 hexadecimal SHA-256 digits, with an exact Ghidra project
Program path. Unknown request fields (including attempted tool/Apply
approval) are rejected, instead of being silently ignored.

The production Java save helper now optionally accepts a live
`BooleanSupplier` which must remain true before expensive
fingerprinting and immediately before sidecar publication. GUI binds
it to active Program object/revision, same Query session and no
task/pending plan. Automation binds it to active Program and revision
plus the operator's opt-in property; an in-flight Program switch,
revision change or feature revocation cannot publish a stale sidecar.
This witness supplements the existing repeated full-input
fingerprints, checkpoint-byte identity, exclusive no-overwrite and
persisted Program identity; it does not grant authorization.

The true Ghidra 12.1.4 PUBLIC CodeBrowser Bearer JSON-RPC CI
executes over 20 invalid identity/authority-shaped requests and
requires HTTP 400 with **no sidecar file**. The real isolated
synthetic Ghidra Java25 restart suite additionally simulates a
Program/session switch deterministically between full scans and
the final exclusive link, proving fail-closed nonpublication.
Original evidence, firmware and saved project are untouched.
The sidecar remains a read-only integrity/provenance receipt;
later Program changes fail at the existing strict import/review
gate, and no old model/session/Apply permission is inherited.
GA-12/13/15/18 remain PARTIAL; GA-14 deferred. No local
Wyse/Precision/Supervisor worker was resumed.


## GA-12/13/15/18 — 2026-11-09: gated creation of full-Program-bound Agentic Review evidence

The previously integrated optional `Import Bound Checkpoint` path
is complemented by explicit `Create Bound Checkpoint` on the real
Query-tab GUI, with source file, NEW destination, new objective,
MC68332/CPU32 choice and human confirmation. Background fingerprint
scans must not freeze Swing EDT or auto-submit an analysis.

Automation API v3 also offers the explicitly disabled-by-default
`agentic.review.binding.create` operation: Bearer authorization PLUS
operator opt-in, synthetic-only or separately authorized isolated
review-copy write policy, exact Program path/import SHA/revision,
bounded objective/profile and one safe filename inside an already
configured local sidecar directory. No arbitrary paths, symlinks,
overwrite, firmware writes, inherited old model, tools or Apply.

The source file is checked before, after and at sidecar publication;
the same is true of the full persisted Program/Listing fingerprint.
A deterministic real Ghidra 12.1.4 PUBLIC synthetic TaskMonitor
changes bytes **during** this inspection and must refuse both
historical Review load and binding publication. The two-independent-
JVM Xvfb/CodeBrowser/JSON-RPC/CLI lane checks actual GUI creation
and authenticated server output after re-opening the Program,
including missing consent, SHA/revision/auth/path/refusal.
The checkpoint and manifested evidence remain statically observed
and untrusted: SHA is not an author's signature, no saved grant
or old approval transfers. GA-12/13/15/18 remain PARTIAL.


## GA-12/13/15/18 — 2026-11-09: opted-in bound Review in actual CodeBrowser

The GA-12 full Program/Listing + source + project + installed analyzer
fingerprint binding from #257 is now wired to a **separate, explicitly
selected** Query-tab `Import Bound Checkpoint` GUI action. The operator
chooses both local source checkpoint and local schema-1 sidecar, and
explicitly chooses `CPU32 generic` or `MC68332` (never inferred).
Asynchronous background fingerprinting prevents Swing EDT stalls.
The original import route remains available as **unbound historical
data**, never implicitly considered provenance-verified.

The real controller refuses replaced Program objects, revised Program
contents, changed chat session, running queries and pending plans
while a binding is checked; it reuses the existing new-chat-only
`stageImportedAgenticDraft` contract: no inherited session grants,
Accept All disabled, read-only tool budget 8, no reused plan,
no automatically started AI/Apply, independent new Submit and
Approve Plan required. No local sidecar or checksum constitutes actor
authentication, past execution, or original analysis-state proof.

An existing two-independent-JVM real Ghidra 12.1.4 PUBLIC /
CodeBrowser Xvfb / deterministic native ReAct / Bearer JSON-RPC CI
lane now writes a local binding in the first JVM and uses the
real **Swing controller entrypoint** after reopening the synthetic
Program in the second JVM. It asserts the button is installed,
fresh chat and read-only policy appear, no Program revision changes
or new model run are triggered, plus wrong Program, wrong MCU and
modified checkpoint fail closed. Existing GUI and CLI regression
checks remain active. No production ECU411 firmware, user project,
OAuth or stopped Wyse/Precision/Supervisor workers. GA-12/13/15/18
remain PARTIAL, GA-14 remains deferred.


## GA-12/13/15/18 — 2026-11-09: full Program-bound saved Agentic Review across JVMs

An additional **explicit opt-in** Java helper creates a local read-only
sidecar that binds a historical complete Agentic evidence checkpoint
and new objective to the existing GA-12 complete input fingerprint,
not merely the old firmware import SHA or transient modification
number. It covers the actual persisted Ghidra Program identity,
Listing, memory, functions, references and installed analyzer build,
with explicit MC68332/CPU32 selection. Only an unchanged Program may
reload this untrusted historical Review source in a fresh JVM;
any change to bytes, function name, imported source file, project
identity, profile or sidecar/checkpoint contents refuses the binding.
Both captures around the read must agree.

A private 0600 create-no-overwrite sidecar records only versioned
identity digests, objective and explicit **false** approval/Apply/
tool/model-restoration flags. This is **not** an approved Review
token, not a true old AI session or an actor signature; source
evidence must still be independently reviewed. It neither changes
existing GUI policy nor silently activates this opt-in binding for
historical legacy files. The real synthetic 12.1.4 PUBLIC Java25
CI repeats the existing three CFG JVMs and nine source JVM phases,
including a saved/reopened unchanged binding, synthetic function
rename, edited byte, different selected MCU, byte-edited source
checkpoint and no-overwrite. Java21/Python and normal extension
regressions remain mandatory. No ECU411, private Ghidra project,
user profile/OAuth or stopped local worker is accessed. GA-12/13/
15/18 remain PARTIAL; GA-14 remains deferred.


## GA-12/13/15/18 — 2026-11-09: bounded rooted Agentic checkpoint ancestry and Review handoff

The previous Agentic history supported only adjacent parent-child
checkpoint verification. New `agentic-lineage-chain-verify` performs
bounded **2–16** checkpoint root-to-leaf checks with exact source
SHA-256, every digest/parent run edge, complete retained evidence,
no repeated run or checkpoint, original imported firmware identity,
and a deterministic SHA-256 chain digest. The root must be unlinked;
a valid isolated pair is not proof that an older multi-run history
has no missing ancestors. This is an integrity/provenance claim
only, **not** authenticated actor identity or model/session replay.

A checkpoint with ancestry may now seed only a **fresh, unapproved**
Review draft, and only when all ancestors are explicitly supplied
oldest first (`--ancestor` repeated) and the chain remains unchanged
across the existing live Ghidra Program/Agentic evidence preflight.
New review drafts record bounded ancestry depth and digest;
`AWAITING_NEW_REVIEW`, no old plan, no tools, no Apply, and no
inherited authorization remain mandatory. Root checkpoints preserve
the existing Review draft path without `--ancestor`.

Python3 deterministically covers three generations, missing,
skipped or reversed links, wrong firmware, rehashed forged nodes,
repeated run, over-limit history, race and no live session, including
false-complete and no inherited approval gates. The existing actual
synthetic Ghidra 12.1.4 PUBLIC Java25 two-JVM CodeBrowser/JSON-RPC
ReAct test now also verifies the *rooted two-entry chain offline
after both Ghidra processes exit*; it does not claim that this test
ran a third native Agentic investigation. GitHub Actions exact
SHA gates include full extension compile and source-specific
regressions. No private ECU411, user Program, OAuth, stopped
Wyse/Precision or Supervisor processes. GA-12/13/15/18 remain
PARTIAL, with GA-14 deferred.


## GA-12/18 — 2026-11-09: V2 RESET inventory cross-counters and source completeness separation

A typed `GA12-CFG-REPORT-2` checkpoint now requires the **full
RESET-visited function set** in the CFG report to equal its independent
JSR/MOVEC `SourceInventory.resetVisited` set. Duplicate CFG RESET
entries and otherwise byte-valid, SHA-256-resealed disagreement are
invalid provenance, not trustworthy completed hardware evidence.
The existing root-recognized and CFG-incomplete flags must still
match. Original historical V1 CFG-only reports remain compatible,
without fabricated JSR/MOVEC source pages.

`eligibleForCompletedRestore` still means the completed **CFG stage**
passes its existing safety gates (review completeness, no CFG/pointer
omissions, no stage limit). Independent
`eligibleForCompleteSourceInventory` now refuses V1/absent sources,
unknown RESET root, incomplete RESET graph, omitted JSR/MOVEC sources
and explicitly uncertain source witnesses. This is a bounded observed
input classification only, never execution, MM/VBR/ISR or Apply proof;
valid partially observed source inventories remain restorable as
static **INCOMPLETE/UNKNOWN** and are not misclassified as corrupt.

Java21 adversarial tests cover duplicated and mismatched RESET
counters, byte-valid mutated V2, interrupted CFG and separate source
completeness. The real Ghidra 12.1.4 PUBLIC Java25 isolated
cross-JVM harness retains its three original CFG phases and extends
to eight typed V2/V1 source phases: cold write, same-input read,
resealed invalid JSR, resealed mismatched RESET, checksum-valid
but incomplete CFG, legacy V1 CFG-only, changed Program bytes,
and generic CPU32 profile refusal. Both malformed and incomplete
checkpoints must trigger **fresh analysis**, not publication of
a misleading completed stage. No private firmware, Ghidra project,
profile, OAuth or stopped Wyse/Precision/Supervisor workers used.
GA-12/18 remain PARTIAL.


## GA-12/18 — 2026-11-09: strict V1/V2 evidence decoding and semantic restore refusal

The typed GA12-CFG-REPORT-1/2 decoder now rejects **noncanonical
Boolean encodings** (only 0 or 1 accepted) and **malformed UTF-8**
(no silent replacement characters in provenance). V2 source inventory
RESET-recognized/incomplete flags must agree with the parent CFG
snapshot. The constructor enforces consistency before persistence,
and decode enforces it again on untrusted bytes before restore.
Malformed source coordinates (odd/out-of-range computed JSR, duplicate
PC) are refused by existing typed SourceInventory validation.
A correctly SHA-256-wrapped disk checkpoint is never mistaken for
proof that its *content* is semantically valid.

A Java21 adversarial suite changes canonical flags, injects invalid
UTF-8 into V1 and V2, creates conflicting RESET summary flags,
and mutates a serialized indirect JSR PC. The real Ghidra 12.1.4
PUBLIC Java25 isolated test extends the completed three-JVM CFG
plus five-JVM V1/V2 restore lane with a sixth V2 phase: it wraps a
semantically impossible odd JSR PC in a **valid exact full-input
disk-store digest**, then requires the restored V2 to be rejected
and fresh synthetic CFG recomputation. Cold/valid V2, legacy V1
CFG-only and stale Program/profile denial remain mandatory.

Importantly, **observed source inventory incompleteness** (unknown
indirect JSR or omitted MOVEC witnesses) remains visible and tagged
INCOMPLETE/UNKNOWN; it is not equated with corruption and never
becomes proof of missing hardware actions. Only corrupted or
internally contradictory checkpoint provenance is refused.
No production firmware, Ghidra projects/profiles, secrets or
stopped local Wyse/Precision/Supervisor testing lanes are touched.
This does not prove executed CALL, active MM/VBR/ISR, or Review/Apply
permission. GA-12/18 remain PARTIAL.


## GA-01/02/03/11/12/18 — 2026-11-09: real cross-JVM V2 source report restore, V1 conservative migration

An additional GA-12 acceptance lane expands the existing **three**
independent actual Ghidra 12.1.4 PUBLIC Java25 CFG restart processes
with **five independent JVMs** operating on a SECOND isolated,
byte-exact CPU32 RESET/JSR/MOVEC synthetic Program. A real Ghidra
headless bootstrap disassembles each source witness and creates the
same five defined functions used by the native-source tests; only
this disposable synthetic project is saved.

The V2 phases verify cold computed (source-write), exact same-input
reopen (source-read), historical GA12-CFG-REPORT-1 legacy restore
(source-v1), changed synthetic byte input (source-edit) and generic
CPU32 without explicit MC68332 selection (source-profile). The
full analysis-input fingerprint is independently captured in each
new JVM, including Program/Listing, imported SHA, language, selected
profile and extension identity. The V2 read must be **reused** with
both typed JSR/MOVEC source pairs and the unresolved JSR omission
count preserved; an in-place changed byte must yield a different
full-input hash and **recompute**, without reusing stale evidence.
Selecting CPU32 generic instead of MC68332 must not restore or
publish device-specific source rows. The historic V1 snapshot is
written under the same exact existing disk key for the isolated
fixture; it may restore CFG evidence only and MUST NOT synthesize
missing JSR/MOVEC witness pages. V2 inventory incompleteness is
still explicit, never promoted to complete firmware coverage.

CI requires the distinct true synthetic Ghidra bootstrap PASS
marker and **all eight independent JVM phase JSON receipts**,
plus full Java25 extension build. No AI model, host Supervisor,
running worker, Wyse/Precision project, original ECU411 firmware,
user profile or OAuth secret participates. Results are per exact
PR commit; merely decoding V1/V2 bytes in Java21 is not a substitute
for this real Ghidra restart check. Safety interpretation remains
static-only, not executed JSR, latched SIMCR/MM, selected VBR/ISR,
hardware address map or Review/Apply approval. GA-01/02/03/11/
12/18 remain PARTIAL; GA-14 remains deferred.


## GA-01/02/03/11/12/18 — 2026-11-09: real CodeBrowser RPC source pages, V2 durable source inventories

The previously merged bounded source-pair API now has an
isolated genuine Ghidra 12.1.4 PUBLIC Swing/CodeBrowser/Xvfb
**end-to-end JSON-RPC** acceptance path. Its THIRD synthetic
CPU32 Program uses the exact same source bytes, Listing disassembly,
Ghidra functions and branch-separated RESET/JSR/MOVEC witness
positions validated by the native headless regression:
RESET direct function 0x130, computed JSR 0x138 to SIMCR/MM
candidate 0x180 and MOVEC 0x144 in a different CFG arm; an
independent 0x200 function has computed JSR 0x206 before MOVEC
0x208. A disconnected unresolved JSR (A1) at 0x240 is an
UNKNOWN source and must increase omitted witness count, never
erase the two established pairs.

The native CodeBrowser scenario caught a stale-generation regression:
switching from synthetic Program A to B and then back to A could
reuse the old completed UI evidence because the Program modification
number had not changed. GhidrAssistPlugin.programActivated now
invalidates the departing Program's HardwareFlowStageCache and
HardwareEvidenceCache; HardwareAnalysisTab.currentScan requires
its exact stage epoch for **all** reports, including generic CPU32
and legacy-restored reports. This prevents old JSR/MOVEC page cursors,
checkpoint-derived CFG evidence and previous GUI report exports from
reviving across a CodeBrowser context switch. The API's existing
unsaved-Program switch refusal stays in force; the isolated native
fixture saves ONLY its synthetic Ghidra bootstrap before switching.

The real CodeBrowser test exercises authenticated production
`hardware.source_pairs.page` over HTTP: explicit generic CPU32
refusal; MCU-selected first, second and end pages; deterministic
source PCs and omitted counts; 400 for missing next-page
revision/generation, incorrect revision, forged generation, and
over-limit requests; stale cursor refusal after Program switch
and a new completed analysis with a different generation. The
actual installed `ghidrassist-agent` also assembles the two
pages into a local versioned, no-overwrite SHA-256 checkpoint and
verifies it after the Ghidra process has exited, with tampering
denied. The original synthetic MMIO Program is restored and
tested by all existing GUI regressions. No private firmware or
real user project is involved.

**GA-12 typed CFG report payload version 2**
(`GA12-CFG-REPORT-2`) optionally retains a complete, bounded,
immutable source inventory, including exact indirect-JSR/MOVEC
witnesses, RESET entries, omitted counts and source flags. The
outer disk store still uses its existing exact full-input
fingerprint, analyzer identity, per-program private path and
integrity digest. The decoder *explicitly accepts* legacy
`GA12-CFG-REPORT-1` as a typed completed CFG report but with
`sourceInventory=null`: no source-pair API output is reconstructed
from historic text/Markdown. V2 source inventory, if present, is
strictly bounded by the 64/32 source caps and rejects malformed,
truncated, unknown-future and oversized data. V2 correctly
reconstructs the same source evidence after a valid exact-input
disk restore. A valid V1 restored report is still eligible for
its original safe CFG fixed-point result, but **not** for source
pagination, and never for Review/Apply.

CI requires the full Java25 Ghidra build, real synthetic CodeBrowser
with Bearer HTTP and actual installed CLI, Java21 V1/V2 binary
roundtrip and legacy compatibility, and deterministic SHA-256 local
snapshot checks. This is CI synthetic GUI success, NOT manually
observed Wyse/Precision or formal Supervisor PASS. The evidence
is static only: no proof of executed JSR/return, MM latch, selected
VBR/ISR, or physical mapping. GA-01/02/03/11/12/18 remain PARTIAL,
and GA-14 is deferred.


## GA-01/02/03/11/12/18 — 2026-11-09: revision-bound Automation source pages and versioned local checkpoint

Completed, explicitly MC68332-selected Hardware Analysis now retains
the **bounded immutable** CPU32 indirect-JSR/MOVEC source inventory
(max 64 indirect witnesses, 32 MOVEC sites, 2048 pairs). Automation
API v3 adds authenticated, read-only `hardware.source_pairs.page`,
returning at most 32 stable, deterministically ordered pair rows,
total pair count, omitted/unknown source counts, RESET relation,
source SHA, Program modification revision, completed-report generation
token, and GA-12 stage epoch. Page offsets are valid only within the
SAME in-memory Program revision and generation; subsequent page
requests require both the expected revision and expected generation.
Explicit checkpoint clear also invalidates the cursor without a
Program modification. The API never creates a direct CALL edge,
invokes an AI model, approves Apply or claims runtime SIMCR/MM/VBR/ISR.

Data comes ONLY from the actual successful production flow analysis,
passed through the completed Hardware Inventory into the UI; the
source inventory is intentionally not serialized by legacy GA-12
durable CFG report snapshots. If only an old durable report was
restored, pagination fails with SOURCE_INVENTORY_NOT_RETAINED instead
of parsing Markdown, creating invented provenance or publishing
incomplete evidence as if complete. Ordinary report export and
first-page Markdown retain backward compatibility.

`ghidrassist-agent source-pairs` fetches one page. The new explicit
`source-pairs-checkpoint --output <local path>` reassembles all
bounded source pages under the exact server-supplied revision and
generation. It writes only a local atomic create-no-overwrite JSON
envelope with versioned kind, original import SHA, stage epoch,
row counts, omitted counts, source flags and SHA-256 of canonical
payload. Offline `source-pairs-verify --input <path>` refuses
tampering, duplicate/unsorted rows, inconsistent counts and
false-complete source claims. The JSON is a **read-only provenance
snapshot**, not a Ghidra saved Program, a resumable CFG checkpoint,
a source of Apply approval or a cross-revision cursor. Missing
source SHA and omitted/unknown source witnesses cannot claim
complete evidence.

Acceptance requires Java21 source and native Ghidra 12.1.4 PUBLIC
Java25 extension CI. Native synthetic CPU32 report tests inspect
both source pages from the exact production Report, require all
existing RESET/JSR/SIMCR/MOVEC relations and explicitly retire the
stage epoch without revising the Program. Python deterministic
CLI tests cover page stitching, race, changing generation/revision,
incomplete inventory, no-overwrite and checksum tampering. This
does not restore private ECU411 firmware, user Program, profile,
OAuth or suspended Wyse/Precision/Supervisor tests. GA-01/02/03/
11/12/18 remain PARTIAL; GA-14 remains deferred.


## GA-01/02/03/11/12/18 — 2026-11-09: complete bounded joint-source pagination

The production RESET / byte-witnessed JSR / conditional MM MAY / MOVEC
co-location used to expose at most the first 32 joined pairs. This
package adds an explicit **bounded, immutable, deterministic offset /
limit page API** for the existing pure-Java source-join solver. The
old inspect(...) entry point remains the first page (offset 0), so
existing report clients and native CPU32 headless evidence continue
to work. Each returned page includes total observed pair count,
selected input source counts, omitted indirect/MOVEC evidence,
page offset/limit/nextOffset and hasMore. The full pair count and
omitted counts must NEVER be reduced to the visible row count.
No page caches all candidate pairs; it enumerates only the bounded
64 indirect x 32 MOVEC source inventory, at most 2048 pairs, and
materializes at most 32 output rows. The cursor denotes a source
ordering within one Program/revision only; it is not a cross-revision
durable resume token or proof that omitted or unknown sources are
absent.

Deterministic Java21 regression stitches all 64 pages of 32 pairs,
checks no duplicates or gaps, first/middle/final/out-of-range
windows, omission counts, uncertain RESET source, input order
invariance, cap rejection and immutable rows. Page markdown is
rendered under HardwareJointSourcePublication's entry/exit
identity/revision/epoch fence; changing the Program revision during
rendering or invalidating the stage refuses the entire page. The
existing Ghidra 12.1.4 PUBLIC native synthetic same-Program
RESET/JSR/MM/MOVEC test also verifies that production Markdown
has first-page metadata with exact count and no phantom next page.
This is not a claim that external Automation API clients can yet
request arbitrary pages: wiring page requests into that API and
versioned durable GA-12 checkpoint provenance remain later work.

Safety: synthetic CI only; no original ECU411, private project,
profile, OAuth, runtime MM latch, selected VBR, ISR execution,
physical chip-select mapping, automatic Apply, or stopped
Wyse/Precision/Supervisor test worker. GA-01/02/03/11/12/18
remain PARTIAL and GA-14 is deferred.


## GA-01/02/03/11/12/18 — 2026-11-09: native Ghidra in-flight revision refusal and unproven JSR inventory

An isolated, byte-exact CPU32 synthetic Program extends the already
verified production RESET/direct-CALL/byte-proven indirect JSR/SIMCR-MM/
MOVEC-to-VBR source report with a disconnected unknown JSR (A1) at
0x240. This decoded computed CALL has **no** bounded MOVEA source
proof. It must increase the joint source report's omitted/UNKNOWN
indirect witness inventory while preserving the two independent
byte-proven JSR/MOVEC source pairs. It never creates a direct CALL
edge, proves lack of MMIO writes or changes the original firmware.

After the production report's ordinary generic CPU32 refusal,
selected MC68332 source join, RESET subset and branch/CFG tests, the
**same native 12.1.4 PUBLIC GhidraScript** runs production Analyze
twice with a TaskMonitor proxy that makes a committed, comment-only
revision edit to the *isolated synthetic Program* after respectively
one and twelve actual monitor checkpoints. A new Ghidra transaction
updates the real Program modification number while the analysis is
in progress; a Java-only synthetic revision token is insufficient.
The production method must reject both edits with STALE_REVISION
or fail-closed cancellation and never return a partial Report.
GitHub Actions requires the distinct native
"GA18 REAL JOINT REVISION REFUSAL PASS: injected=2 unresolved=1"
marker in addition to the existing full same-Program source evidence
PASS marker. This is an integrated interruption regression,
not a formal Wyse/Precision/Supervisor host PASS.

Safe scope: synthetic fixture only; no ECU411 image, production
Ghidra Program, user profile, credentials, OAuth, Review/Apply or
stopped local testing. The static source report does not infer
executed JSR, actually latched SIMCR/MM, active VBR/ISR or a
physical hardware mapping. Exact-PR-head full Java25 extension
build, Java21 source regressions where triggered and real synthetic
headless Actions are required before merging. GA-01/02/03/11/12/18
remain PARTIAL; GA-14 remains deferred.


## GA-01/02/03/11/12/18 — 2026-11-09: atomic full-report revision safety after RESET/JSR/MOVEC source reconciliation

The real-Ghidra RESET/direct-CALL/byte-witnessed indirect-JSR/SIMCR-MM/
MOVEC-to-VBR production report from merged #247 previously checked
Ghidra Program revision at selected CFG/CALL analysis stages but did
NOT fence **the complete final Markdown report** at publication.
An analysis edit, native Undo/Redo, imported source identity change,
explicit MC68332 profile transition, Program switch or stage cache
invalidation after a previously accepted row could otherwise leave
stale RESET, JSR, MMIO or MOVEC locations in output.

A bounded read-only HardwareJointSourcePublication now captures an
identity-bound HardwareAnalysisRevision and process-local function
stage epoch once at the start. The source-join publication checks
this exact revision before and after rendering; the complete final
report, after source evidence/CSV/roles have been assembled, checks
the same revision again on entry and exit. A stale epoch/revision
throws STALE_REVISION; no partially rendered markdown or returned
Report is made available, and no stale report is persisted as
GA-12 checkpoint. Explicit invalidation is recognized even when
Program modification number stays constant. No Apply authorization,
storage schema, source import or user Program is changed.

The prior source join also omitted unresolved/unproven computed CALL
sites from its incompleteness count; those sites now contribute to
the reported unresolved/omitted indirect inventory so that source
silence cannot be mistaken for a complete negative MMIO conclusion.
The existing 32-pair display bound, independent VBR site-count
limits, RESET subset distinction, unknown/partial CFG route safety,
and static-only interpretation are retained.

Java21 deterministic acceptance forces edits at renderer entry
and exit, same-name/different Program, original source SHA and
language changes, device selection changes, explicit stage epoch
retirement, late Undo/Redo-style revisions, and a controlled
two-sample race after source text construction; every failure
discards the whole report rather than leaving earlier source rows.
Exact SHA full Ghidra 12.1.4 PUBLIC Java25 extension build and
existing genuine synthetic same-Program RESET/JSR/MOVEC headless
test remain mandatory. No ECU411 firmware, user project/profile,
OAuth or stopped Wyse/Precision/Supervisor worker touched.
The gate protects evidence freshness, not real instruction execution,
latched MM, active VBR/ISR, physical chip selects or Review/Apply.
GA-01/02/03/11/12/18 remain PARTIAL, GA-14 deferred.


## GA-01/02/03/11/18 — 2026-11-09: real same-Program RESET / byte-witnessed JSR / MOVEC source correlation

The native CPU32 Listing CFG fixture from #246 verified Ghidra's
instruction flow with representative addresses, but not the **whole
production source join**. This package adds an exact isolated CPU32
binary with a plausible image-zero RESET PC at 0x100, an exact direct
JSR to function 0x130, byte-proven MOVEA.L #0x180,A0 + JSR (A0)
at 0x132/0x138, and a separate MOVEC D0,VBR at 0x144. A decoded
BNE/BRA diamond places the JSR and MOVEC sites in mutually exclusive
static arms. The synthetic indirect target at 0x180 contains a
literal source candidate STORE to MC68332 SIMCR 0xFFFA00.
A second independent function at 0x200 contains an indirect JSR
at 0x206 and a MOVEC at 0x208 in a forward CFG path but is **outside**
the bounded observed RESET direct-call subset. Both source functions
share the same indirect target; they do not create new RESET edges.

The new native headless GhidraScript reads original opcode words,
validates decoded instructions, exact Function bodies and real Listing
branch successors, then uses the actual packaged GhidrAssist JAR to
call production GhidraHardwareFlowService.analyze on the **same**
synthetic Program in generic CPU32 and explicitly selected MC68332
modes. The generic-device report must refuse MCU-specific claims.
The selected report must preserve two distinct same-function source
pairs, the RESET-subset distinction, MAY-to-MM source classification
and separate CFG relations NO_OBSERVED_ORDERED_ROUTE and
POSSIBLE_JSR_BEFORE_MOVEC. GitHub Actions requires a native PASS
banner after the complete Java25 extension build and preceding
synthetic tests. Existing independent Java21 and hardware gates remain
applicable. No alternate toy implementation supplies the production
join output.

A static JSR path does not prove an executed call or return;
branch separation is not a runtime proof; a source MMIO write does
not establish latched MM, and MOVEC does not establish selected VBR,
ISR activity, physical chip-select map, or Review/Apply entitlement.
The synthetic data is not ECU411 firmware. No production Ghidra
project, profile/OAuth or stopped Wyse/Precision/Supervisor test
worker is modified. GA-01/02/03/11/18 remain PARTIAL; GA-14 deferred.

## GA-01/02/03/11/18 — 2026-11-09: real Ghidra CPU32 branch/cycle CFG source-route acceptance

The Java21 pure CFG site-order regression already covers diamond and
loop models; the previous native Ghidra source fixture only required
presence of the production report heading. This package adds an
**independent byte-exact isolated CPU32 binary** with BNE/BRA
branch-separated instruction paths, a backward conditional loop,
a linear path, and an unresolved JMP (A0). A Java GhidraScript
calls Ghidra 12.1.4 PUBLIC's actual DisassembleCommand, verifies
original opcode bytes, decoded Listing mnemonics and instruction
lengths, and extracts real getFallThrough/getFlows() successors.
Those decoded edges are passed to the **actual packaged extension
JAR's** HardwareCfgSiteOrder (not a copied test implementation),
with assertions on branch separation, forward/reverse reachability,
cyclic bidirectional reachability, incomplete Listing and unreachable
computed jump targets. The extension build Actions job requires
an explicit PASS banner from that headless process and fails closed
on any reported test exception or missing banner.

The new synthetic image cannot prove JSR and MOVEC **execution**:
the selected test PCs are representative sites for graph-order
classification, and the independently tested production report
continues to require explicit MC68332 selection and byte-proven
indirect JSR / MOVEC sources before attempting a real same-function
join. The CFG order relation never creates a direct CALL edge,
RESET execution claim, active SIMCR/MM, selected VBR, ISR or
Review/Apply authorization. The synthetic binary has no private
firmware or user data. Acceptance is exact-head Java21 source checks,
full Ghidra 12.1.4 PUBLIC Java25 extension compilation, real
headless CPU32 fixture and existing hardware/GA-12 safety gates.
No user Ghidra projects/profiles/OAuth or stopped Wyse/Precision/
Supervisor jobs touched. GA-01/02/03/11/18 remain PARTIAL,
GA-14 deferred.


## GA-01/02/03/11/18 — 2026-11-09: bounded same-function JSR/MOVEC CFG route evidence

The source-only indirect-JSR ↔ MOVEC-to-VBR same-function report now
adds a **separate** static instruction CFG order annotation based on
actual Ghidra Listing successors. Distinct source sites receive one
of POSSIBLE_JSR_BEFORE_MOVEC, POSSIBLE_MOVEC_BEFORE_JSR,
POSSIBLE_BOTH_ORDERS, NO_OBSERVED_ORDERED_ROUTE or UNKNOWN. The
bounded graph refuses incomplete decoding, missing or unreachable
source PCs, off-graph edges, duplicate PCs, unmodeled computed jumps,
CALLOTHER, outside-function jumps, truncated dataflow, over-budget
functions and out-of-domain nodes. A computed JSR itself remains a
CALL barrier with only **potential** fallthrough; neither call return
nor any hardware side effect is established. Site co-location remains
independent from CFG order; no indirect RESET edge is invented.

The Java21 deterministic tests cover branch-separated sites, forward
and reverse paths, loops, incomplete/unreachable/malformed CFG,
source-list immutability, 24-bit bounds and the 1500-node cap. The
existing real synthetic Ghidra 12.1.4 PUBLIC RESET/VBR script now
requires the new source-only CFG section in the device-selected
production report, plus generic CPU32 profile refusal. Acceptance:
exact final SHA Java21 test, full Java25 Ghidra extension build,
and genuine synthetic headless GitHub Actions. This is NOT evidence
of executed instruction order, active MM, selected VBR, active ISR,
physical device mapping or Review/Apply entitlement. No original
ECU411 firmware, user projects/profile/OAuth or stopped
Wyse/Precision/Supervisor tests touched. GA-01/02/03/11/18 PARTIAL;
GA-14 deferred.


## GA-01/02/03/11/18 — 2026-11-09: bounded RESET / indirect SIMCR-MM / MOVEC-VBR co-location

The production hardware flow previously emitted independent static
`HardwareIndirectMmMay` and MOVEC-to-VBR source-table sections,
but could not show whether a **byte-proven indirect JSR MAY-to-SIMCR
source** and an independently decoded **MOVEC-to-VBR source** were
located inside the **same function** in the observed bounded RESET
direct-CALL subset. A new pure-Java,
`HardwareResetIndirectVbrCorrelation` source-only join renders exact
per-instruction identities, possible indirect target, candidate
source-image VBR base, and whether the containing function belongs
to the observed RESET direct-call subset. It is wired into
`GhidraHardwareFlowService` only after explicit MC68332 selection,
using the existing same-Program indirect MM and VBR inventories,
without creating or changing any CALL edge.

**Critical evidence limit:** co-location in one function does not
prove a feasible CFG path between the instructions, their execution
order, an executed indirect JSR, a prior SIMCR write, the latched MM
state, a selected VBR, hardware IRQ/ISR or any Apply permission.
The two potential effects stay separate, even if both are source
candidates within a function linked by RESET graph membership.
UNKNOWN/partial CFG sources and an unrecognized RESET root remain
explicit. An invalid/missing candidate VBR table base is UNKNOWN.
Every class/result is immutable and bounded (64 indirect inputs,
32 MOVEC inputs, 32 displayed pairs); missing source records,
overflow and truncated displays carry explicit incompleteness
rather than negative conclusions. Unaligned/odd indirect JSR or
target identities from the broader byte-witness inventory are counted
as omitted/UNKNOWN instead of crashing the entire hardware Analyze.
Generic CPU32 yields a clear not-evaluated profile gate.

The independent deterministic Java21 regression covers same-function
pairing, unrelated source exclusion, independent observed/unknown
RESET membership, unknown MM source and VBR, competing candidate
pairs, complete vs clipped evidence, duplicate instruction-site
refusal, 24-bit source scope and illegal PC/owner coordinates.
Acceptance requires exact final PR SHA Java21 workflow, full Ghidra
12.1.4 PUBLIC Java25 extension build, and real synthetic Ghidra
headless hardware/RESET/CPU32 regressions on GitHub Actions.
Original ECU411 firmware, production Ghidra projects, local profiles,
OAuth and stopped Wyse/Precision/Supervisor tests untouched.
GA-01/02/03/11/18 remain PARTIAL; GA-14 deferred.

## GA-01/02/03/11/18 — 2026-11-09: RESET-aware bounded MOVEC/VBR source-image scan priority

When more than three distinct static MOVEC-to-VBR candidate bases
were recognized, the GA-11 read-only table planner previously scanned
the **lowest numeric bases**. This could omit the candidate from a
known static RESET direct-call subset solely because an unrelated
source image contained lower numerical table addresses.

The planner now preserves the same strict **three-table** and
**32-displayed-site** bounds, but ranks each DISTINCT candidate base
by the best available source site: observed bounded RESET direct-call
subset before outside/unknown sources; within each relation, complete
local MOVEC source context before incomplete CFG/unknown prior CALL.
Equal ranks use ascending address for deterministic output, and
multiple MOVEC sites referencing one base share the best (minimum)
rank. Unknown RESET roots cannot supply privileged RESET membership.
This is a **scan-budget heuristic only**, NOT a claim that the CPU
executed RESET, that a MOVEC write selected a particular VBR, that
the ISR/IRQ is active, or that its hardware effects occurred.

A MOVEC source site must also have an even function entry and
instruction PC inside the selected MC68332 24-bit source domain,
and its instruction PC cannot precede its declaring function entry.
Malformed source ownership fails closed before any table is scanned.
Existing Ghidra vector classification, VBR source-image reading,
24-bit table-end and SIMD/MMIO controls are unchanged.

Java21 deterministic regressions cover five candidate table bases
under a three-table budget, duplicate best-source ranking, unknown
RESET root, incomplete CFG and prior-call uncertainty, independent
display/table bounds and malformed MOVEC source ownership. Exact
final SHA acceptance requires the focused Java21 VBR test, complete
Ghidra 12.1.4 PUBLIC Java25 extension build, and real synthetic
RESET/VBR/ISR/CPU32 headless GitHub Actions regression. No original
ECU411 firmware, production Ghidra project, user profile/OAuth or
stopped Wyse/Precision/Supervisor worker touched. GA-01/02/03/11/18
remain PARTIAL; GA-14 deferred.

## GA-02/03/11/18 — 2026-11-09: require independent outer CALLs for two-hop MMIO agreement

The read-only two-hop CPU32 pipeline (sampled outer CALL → verified
acyclic bridge → exact inner CALL → leaf STORE) now requires **at least
two distinct complete outer CALL PCs** before returning
`SAMPLED_AGREEMENT`. This applies both to the public whole-sample
inspector and to each exact bridge/leaf/STORE cohort independently.
Previously one completely decoded outer CALL could be classified as
cross-CALL agreement even though no second call supplied corroborating
source context. Singleton cohorts now return `INCOMPLETE` with no
approved address/word/bit width, while preserving bounded source-only
provenance; a different bridge's independent pair cannot lend its
caller count to the singleton bridge.

The deterministic Java21 regressions cover a one-caller exact bridge
and leaf, global and scoped inspectors, a mixed three-caller inventory
with one singleton bridge and another independently agreeing pair,
and the production Markdown representation. Existing divergent,
branch-convergent, pagination, source-identity, revision, stack A7,
RESET/ISR and Ghidra synthetic tests remain mandatory. The new
restriction does **not** upgrade any sampled result into execution
proof, active SIMCR/MM, physical CS mapping, active relocated VBR/ISR,
or Review/Apply entitlement. The source register solver, native
Ghidra Listing and transactional checkpoints are unchanged. Require
exact final SHA Java21 workflow, full Ghidra 12.1.4 PUBLIC Java25
extension build and relevant actual synthetic headless Actions.
GA-01/02/03/11/18 remain PARTIAL; GA-14 remains deferred. No
original ECU411 firmware, user Ghidra project/profile/OAuth or
stopped Wyse/Precision/Supervisor workers touched.

## GA-02/03/12/18 — 2026-11-09: atomic revision-bound cross-CALL source report

The existing one-hop sampled CALL-site reconciliation continues to
require a distinct complete source row for every sampled caller at the
same callee and exact STORE PC; no new execution or MMIO certainty is
inferred. A single complete CALL now explicitly returns `INCOMPLETE` instead
of `SAMPLED_AGREEMENT`: at least two distinct direct caller sites are
required for a cross-CALL assertion, including for direct API callers
outside the production Markdown renderer. Previously its Markdown renderer validated the live Ghidra
Program revision separately around each row but could keep an earlier
known address/word if the Program changed after that row, including
the early return at the bounded display cap.

The whole cross-CALL Markdown publication now checks the captured
`HardwareAnalysisRevision` on entry and **again immediately before
returning all text**, including the clipped-display case. A changed
Program identity, modification number, MCU profile, language or source
SHA discards **all** sampled source locations, provenance, address and
word; the renderer returns only a `STALE_REVISION` refusal. No stale
report section can be promoted into a GA-12 checkpoint or trusted
hardware conclusion by a partial earlier row. The existing per-row
checks remain in place. Deterministic Java21 regression forces an edit
after successful source reconciliation and at the report-cap branch;
both must erase all address and STORE evidence. An unchanged report
retains the explicit `INCOMPLETE DISPLAY` marker.

Acceptance: exact-HEAD Java21 reconciliation tests, full Ghidra
12.1.4 PUBLIC Java25 extension build and applicable genuine synthetic
GitHub Actions regression. This protects report publication; it
does not prove executed CALL/RESET, active MM, physical bus mapping,
VBR/ISR activation or permission to Review/Apply. No ECU411 firmware,
user Ghidra projects/profiles/OAuth or stopped Wyse/Precision/
Supervisor workers touched. GA-02/03/12/18 remain PARTIAL.

## GA-06/10/16/18 — 2026-11-09: SIM D-2 source-backed register byte offsets and access

Following the source-only SIMCR/SYNCR bit-diagram and mask verification,
ten further SIM register rows are now correlated with the independently
inspected **MC68332UM Table D-2** on Appendix D-4/PDF218 and its
D-5/PDF219 continuation. This addresses the non-bitfield profile gap:
seven previously `UNVERIFIED` register-source metadata entries now
carry concrete physical folio and source `S`/ `S/U` access classes
for SYPCR, SWSR, PORTE0, DDRE, PFPAR and CSPAR0/1. Existing
CSBAR0, CSBAR8, CSOR8 remain included as source-page boundary
witnesses, but no active chip-select mapping is asserted.

The reviewed table uses **aligned 16-bit row addresses** for both
16-bit registers and registers occupying the **lower byte**.
SYPCR is physically `0xFFFA21` in row `$YFFA20`; SWSR
`0xFFFA27` in row `$YFFA26`; PORTE0 `0xFFFA11` in row
`$YFFA10`. The new pure-Java, bounded, read-only
`HardwareSimD2RegisterWitness` keeps these identities separate,
checks width and profile access class, and matches each register
name after its **own** row address on the claimed physical page
before the next address, including wrapped SYPCR text.
Missing/shifted PDF page and changed profile claims return
incomplete instead of a trusted address.

The existing publisher-NXP CI first validates immutable PDF
SHA-256 and total 265 physical pages and then verifies ten
Table D-2 rows from exact PDF pages 218/219; independent
Java21 tests cover bad row association, wrong pages,
unbounded inputs and low-byte addresses. Full Ghidra
12.1.4 PUBLIC Java25 build and relevant real synthetic
safety gates remain required on exact HEAD. These static
catalog addresses do **not** prove active SIMCR/MM, configured
watchdog, CSBAR/CSOR physical bus map, runtime execution or
read/write permission. No local RAG copy authenticated, original
ECU411 firmware, user Ghidra project or OAuth modified.
GA-06/10/16/18 remain PARTIAL; GA-14 deferred. Stopped
Wyse/Precision/Supervisor tests remain stopped.

## GA-06/10/16/18 — 2026-11-09: exact MC68332 chip-select address-table PDF evidence

After the 15 SIMCR/SYNCR diagram-to-mask checks and the separately
completed GA-08/13 transactional pointer receipt package (merged #238),
this bounded read-only work expands manufacturer register evidence to
26 chip-select-related SIM entries. A reviewed Table D-2
`HardwareSimChipSelectTableWitness` validates the actual **address,
register role, physical publisher-PDF folio and concrete profile
offset/width** for CSPAR0/1, CSBARBT/CSORBT and CSBAR0..10/CSOR0..10.
It preserves the non-obvious folio boundary: CSBAR4 $YFFA5C is
printed D-4 / physical PDF 218, while CSOR4 $YFFA5E begins D-5 /
physical PDF 219. Changed rows, wrong/swapped/absent pages, duplicate
PDF rows and generic CPU32 scope cannot become verified register
addresses. The implementation neither infers additional field masks
nor modifies existing chip-select decoders.

The independent official manufacturer-PDF Actions job verifies
the same reviewed SHA-256/265-page MC68332UM source, extracts exact
physical PDF 218/219 and runs all 26 table-row checks; standalone
Java21 tests exercise deterministic negative cases without source
network access. Full Ghidra 12.1.4 PUBLIC Java25 extension
compilation and actual synthetic headless safety regression remain
mandatory at final exact commit SHA.

Evidence is static **register-address metadata** only. A register
row does not prove physical CS assertion, active MM, external bus
mapping, an executed firmware write or Review/Apply eligibility.
No original ECU411 firmware/user Ghidra projects/OAuth modified,
no stopped Wyse/Precision/Supervisor workers restarted.
GA-06/10/16/18 remain PARTIAL; GA-14 deferred.


## GA-08/13/18 — 2026-11-09: transactional argument/local pointer rename receipts

Previously the GA-13 Program Options receipt and revision-guarded
read-only audit covered approved **Function** renames, while actual
Ghidra parameter/local pointer renames used atomic explicit
Review/Apply/Undo but left no correlated saved operation record.

A versioned, SHA-256-integrity-checked, bounded
`HardwareScopedVariableReceipt` now records each **explicitly
approved** existing typed pointer variable rename in the Ghidra
Program's own transactional Options. The storage key binds the
exact `Function entry / PARAMETER|LOCAL / ordinal`; the body
retains storage identity, before/after names, review-time Program
modification number, source SHA and the operation origin with
**actor UNKNOWN**. The checksum detects accidental corruption;
it does NOT authenticate editor identity or make the receipt
tamper-proof. Any previously stored record at a target key blocks
silent overwrite and the ENTIRE selected batch rolls back.

`HardwareScopedVariableService.audit(Program)` reads the same
Program Options, decodes *all* records with strict version/key
checks, and independently looks up live typed Ghidra variables
by function/kind/ordinal. Each row distinguishes current approved
name from changed name, changed pointer type/SourceType, changed
storage, missing variable, changed source import or missing source
identity. `auditCsv(Program)` and the immutable
`Snapshot.csvRevisionBound` refuse reports after edits, native
Undo/Redo, Program switches or revision changes between source
collection and CSV publication. CSV remains read-only, sanitized
against spreadsheet formulas and never an Apply input.

Deterministic Java21 regressions exercise canonical serialization,
checksum tampering, invalid/oversized records, duplicate and
foreign Options keys, stale Program owner/revision, mid-export
race, altered pointer type/storage/name and source SHA uncertainty.
The real synthetic Ghidra 12.1.4 PUBLIC headless fixture checks
two original argument/local receipts, Undo removing both, Redo
restoring both, rejected stale CSV, then one explicit four-variable
batch across two independent Functions, preserving the older
two receipts through the newer batch's Undo/Redo. A **separate
two-JVM, same-on-disk-project regression** now saves actual typed
parameter and local receipts alongside a function receipt in
the first Ghidra process, reopens that same isolated Program
in the second process, and requires both current names, storage
identities and source import checksum to survive without any
read-only audit mutation. No new
automatic naming, inferred A-register variables, actor attribution,
external database, production firmware or user settings.
No model tests or stopped Wyse/Precision/Supervisor.

GA-08/13/18 remain PARTIAL, GA-14 deferred. Exact final HEAD
Actions full Java25 extension build, Java21 policy and genuine
synthetic Ghidra tests required before integration.


## GA-06/10/16/18 — 2026-11-09: MC68332UM source-checked register mask diagrams

The previous 15-field MC68332 SIMCR/SYNCR source ledger and exact
physical PDF-page token witnesses remain unchanged. A new bounded,
read-only `HardwareBitfieldLayoutWitness` compares all existing
explicitly selected device-profile masks to bit positions
independently reviewed from the MC68332UM Appendix D diagrams:
SIMCR D-5 / physical PDF 219 and SYNCR D-6 / physical PDF 220.
It computes masks from the 15 reviewed MSB:LSB ranges rather than
copying claimed profile masks, rejects missing/extra fields, altered
mask claims, absent/shifted diagram pages and invalid source text.
It also distinguishes a field's physical PDF **diagram page** from
its prose/description page: SUPV is drawn on PDF 219 but described
on 220; RSTEN/STSIM/STEXT drawn on 220, described on 221.
Reserved bits remain uninterpreted (SIMCR `0x1430`, SYNCR
`0x0078`, including SYNCR hardware status bits).

The separate official-NXP-PDF Actions job first validates the
reviewed PDF SHA-256 and 265-page count, extracts exact physical
pages 219–221, then verifies distinctive bit-number headers and
ordered field-diagram text from those same immutable bytes, followed
by the 15 position-to-profile-mask checks. Standalone Java21
regressions cover the independent reference, profile-mask
corruption, swapped page text, missing and unexpected fields, and
bounded input. Full Ghidra 12.1.4 PUBLIC Java25 extension build and
existing hardware CI remain required at the exact final HEAD.

**Evidence limit:** a reviewed PDF diagram plus pinned publisher
source is stronger than a field-name string, but is not an
automated image parser or proof of every documented bit meaning,
reset condition, physical device identity or executed firmware
write. Local/RAG copies remain unauthenticated by this runtime
class; no automatic Review/Apply or private firmware modification.
GA-06/10/16/18 remain PARTIAL, GA-14 deferred. No stopped
Wyse/Precision/Supervisor tests reactivated.


## GA-15/18 — 2026-11-09: complete UTF-16 bounded Agentic response evidence

The existing `BoundedAgenticStream` retained a high UTF-16 surrogate
at the end of an intermediate provider callback while waiting for a
later low surrogate; its `text()` view could therefore briefly expose
an invalid code unit to UI/RAG. A full provider callback shorter than
the configured limit could also bypass source-content validation,
and an invalid limit was accepted if the response was already short.

This package holds an unfinished high surrogate **privately** until
the matching next callback arrives; only complete code points enter
the bounded retained prefix. Unpaired low/high surrogates and input
exceeding the hard cap mark source loss. `completeSource()` remains
false when the final provider callback has an unmatched high;
`fullResponseComplete()` detects malformed full callbacks even
below the cap. `bounded()` always validates the limit and returns
only valid UTF-16 prefix characters. The existing production
`ReActOrchestrator` now marks `FindingsCache` source INCOMPLETE
at both iteration and synthesis completion whenever full text or
stream callback evidence is truncated/invalid. It never upgrades
untrusted partial model text to a complete hardware claim.

Java21 deterministic regression exercises a supplementary Unicode
character split between two callbacks, full-response split at
capacity, isolated low/high surrogates, high followed by ordinary
text, malformed short full callbacks, reset and invalid-limit bypass.
The GA-15 bounded findings workflow executes those tests with the
existing dropped-source and pagination-staleness suite. Full
Ghidra 12.1.4 PUBLIC Java25 build and applicable real synthetic
Automation API/CodeBrowser GitHub Actions remain required on exact
final SHA. There are no model-based test calls, UI Apply permissions,
private firmware or historical Supervisor/Wyse tests.

GA-15/18 remain PARTIAL; GA-14 remains deferred.


## GA-05/08/13/18 — 2026-11-09: correct function-local pointer namespaces across approvals

The existing `HardwareScopedVariableReview.propose` is now safe for
batched previews containing variables from **multiple** Ghidra
Functions: candidate-name collisions are scoped to a specific Function
entry, while the exact candidate identity is `function entry / kind /
ordinal`. Duplicate ordinals under different storage in one Function
are rejected instead of resolving the first convenient storage.
Independent functions may legitimately contain the same stack slot,
ordinal, generated name and proposed pointer placeholder. Existing
Ghidra Service `apply` also rejects repeated
`Function/kind/ordinal` even if a forged Proposal contains another
storage description.

Deterministic Java21 regressions check two independent Functions,
false global collisions, collision within a Function, forged
duplicate ordinal/storage and binding a reviewed Proposal to its
original Function. Actual synthetic Ghidra 12.1.4 PUBLIC headless
uses two independent FunctionManager objects, each with a genuinely
typed pointer parameter and stack local; a single four-item explicit
approval batch must preserve independent Function namespaces.
A late forged observation for the second Function must roll back the
first Function and leave all four names untouched. The same fixture
requires real native Undo/Redo of all four names, strict duplicate
ordinal refusal and denial of stale replay. All five new receipt flags
are mandatory in the Python CI harness.

This is *not* automatic naming from an A-register: every candidate
must refer to an existing Ghidra variable with stable exact type,
ordinal, storage and Function owner. No parameter/local rename
history is claimed when native Undo erases it, no actor identified,
no private MCU firmware/production project changed. Review/Apply
continues to require explicit confirmation and a current Program
revision. No Wyse, Precision or legacy Supervisor.
GA-05/08/13/18 remain PARTIAL; GA-14 deferred.


## GA-08/13/18 — 2026-11-09: live revision-bound approved-rename audit CSV

The existing GA-13 transactional Program Options receipt and
Review/Apply/Undo machinery is retained unchanged. A new
`HardwareFunctionRenameAudit.Snapshot.csvRevisionBound` requires a
matching process-local `HardwareAnalysisRevision` for the source
Program and approved revision before **and after** assembling the
read-only CSV. It throws `STALE_REVISION` if the Program, profile,
import SHA or modification number changes while the report is being
built; no partial receipt export can be presented as current. The
production `HardwareFunctionRenameService.auditCsv(Program)`
performs the existing full Options + live Function/SourceType audit,
then exports through this guard, with no writes or changed Apply
authorization.

Deterministic Java21 source tests cover accepted same Program/source,
changed revision, different Program owner, profile changes, import
source SHA changes and an edit *between* the two CSV checks. The
existing real Ghidra 12.1.4 PUBLIC Java25 headless two-function
approved-renames fixture now requires a current CSV containing the
two GhidrAssist transactional receipts, rejects the previous CSV
after genuine native Undo, and regenerates a new current receipt CSV
after genuine Redo. The Python CI harness requires distinct proof
flags. All existing collision, rollback and corrupt-receipt gates
stay in place. SourceType USER_DEFINED still identifies no human/AI
actor; no append-only history is invented, and native Undo can
remove transactional receipts. Arbitrary local user Ghidra profiles,
ECU411 projects, OAuth and automated Apply remain untouched.

Acceptance is exact-head Java21 + full Ghidra 12.1.4 PUBLIC extension
build and actual synthetic Ghidra CI. No Wyse/Precision/Supervisor
timer or worker. GA-08/13/18 remain PARTIAL; GA-14 deferred.


## GA-06/10/16 — 2026-11-09: exact MC68332UM physical PDF folio field-name witnesses

The 15 previously modeled MC68332 SIMCR/SYNCR bitfield
source-page **claims** remain bounded and device-scoped. This
package adds read-only `HardwareBitfieldPageWitness`, which compares
the complete discriminative field-name token against actual extracted
page text for each claimed one-based physical PDF folio, returning
`NAME_ON_CLAIMED_PAGE`, `NAME_NOT_ON_CLAIMED_PAGE`,
`PAGE_TEXT_MISSING`, `SHORT_NAME_AMBIGUOUS` or
`FIELD_PAGE_CLAIM_UNUSABLE`. The page inventory is limited to 16
items of 256 KiB each and emits immutable rows, mask **claims**,
physical folio numbers, edition claim and publisher checksum metadata.
Short terms `MM`, `W`, `X` and `Y` cannot serve as independent
bitfield witnesses. No text match proves mask/meaning/reset semantics
or execution. Generic CPU32 never inherits the MC68332 ledger.

The existing official SHA-256-pinned MC68332UM source CI gate now
compiles Java21 source-page witnesses **after** validating that the
downloaded NXP publisher PDF matches the reviewed digest and has
265 physical pages; extracts D-5/D-6/D-7 folios 219/220/221; and
requires exact full field-name matches for SHEN on page 219 and
STEXT on page 221. Standalone deterministic Java21 test covers all
11 discriminative synthetic token names, missing/shifted pages,
substring collisions, size caps and unknown device scope.
No PDF bytes or RAG copies are uploaded or authenticated implicitly.
The runtime source ledger remains CLAIM_ONLY; none of these checks
automatically validates a local PDF or warrants Review/Apply.

Acceptance requires the exact final GitHub Actions SHA, official
publisher PDF witness, full Ghidra 12.1.4 PUBLIC Java25 extension
build and regression suite. No Wyse/Precision/Supervisor, private
ECU411, user project/profile, secrets, or production Apply.
GA-06/10/16 remain PARTIAL; GA-08/13 continue independently,
GA-14 deferred.


## GA-02/03/11/12/18 — 2026-11-09: branched two-hop CALL cohorts, two leaves and live Listing revision

The existing bounded two-hop CPU32 solver is retained; this package
extends **source reconciliation**, not the underlying CALL solver.
An exact `bridge entry → leaf entry → STORE PC` cohort is evaluated
independently, so two separate leaf functions and several distinct
STORE instructions within the same leaf do not borrow each other's
caller identities or generate spurious `INCOMPLETE` results. For
each cohort, *all* directly sampled callers entering its verified bridge
must have exactly one matching CALL origin and STORE row. Global solver
uncertainty, hidden pagination, aliases, source omissions, untrusted
bridge-to-leaf links and incomplete caller data still fail closed.
An agreement applies only to sampled direct CALL contexts; it is NOT
proof of execution, active SIMCR/MM, a physical chip-select mapping,
ISR activation, or a Review/Apply entitlement.

A second revision guard surrounds the **whole Markdown report**.
Formerly each row was checked before and after individually; an edit
between rows could leave earlier, stale known values in the report.
Now any changed `HardwareAnalysisRevision` at publication discards
the entire report and every candidate/provenance row. This also
covers the early bounded display return. The original function-stage
epoch guard remains intact, and contextual sources are never stored
in durable GA-12 checkpoints.

Java21 deterministic regression proves a bounded acyclic branched
bridge with two paths assigning identical A1 before nested CALL;
two distinct leaf functions, three STORE PCs and four independent
caller sites; explicit distinct-cohort provenance; a contradictory
branch assignment that leaves the inner MMIO alias unknown; foreign
and truncated row refusal; and a mid-report revision change that
cannot leak earlier source addresses.

The actual synthetic **Ghidra 12.1.4 PUBLIC** headless fixture now
decodes both a CPU32 BNE/BRA-convergent bridge and two distinct leaf
functions with two STORE PCs in the first. It validates the
three-source-cohort reconciliation from actual Ghidra-translated
Listing/P-code steps. The same integration uses an actual CodeUnit
EOL annotation transaction on its synthetic bridge to advance the
real `Program.getModificationNumber()`; pre-change two-hop source
provenance must be rejected as `STALE_REVISION` with no address or
caller provenance, while the transaction rollback keeps source bytes
unchanged. The harness explicitly requires these receipts.

All claims remain static and limited to modeled synthetic CPU32
source paths. Requirements: deterministic Java21 tests, full
Ghidra Java25 extension compilation, exact-HEAD GitHub Actions
and genuine synthetic Ghidra headless regression. Do not run
stopped Wyse/Precision/Supervisor, modify private firmware,
production projects or Apply. GA-02/03/11/12/18 stay PARTIAL;
GA-14 remains deferred.


## GA-02/03/12/18 — 2026-11-09: sampled two-hop CALL source provenance

The two-hop CPU32 direct outer CALL -> fully decoded bridge with one
inner direct CALL -> bounded leaf STORE solver was already implemented.
This package does **not** duplicate that solver or promote its
source-only MAY observations to a global callee effect.

A bounded, read-only second-level reconciliation groups rows for one
leaf STORE PC while retaining outer caller PC, outer CALL PC, bridge
entry, nested CALL PC and final leaf/store origin. Independent sampled
CALL contexts with matching width/address/word may be labeled
SAMPLED_AGREEMENT; differing contexts are SAMPLED_DIVERGENCE.
Any skipped/invalid outer or bridge, unknown inner A/D register, missing
leaf, unresolved STORE alias, mismatched source/bridge origin, duplicate
or foreign source, pagination or incomplete caller is INCOMPLETE.
The report explicitly marks unsampled outer CALLs as UNKNOWN. Neither
agreement nor divergence is runtime execution, active SIMCR/MM, global
firmware completeness, a physical bus mapping or Review/Apply approval.

A process-local HardwareAnalysisRevision comparison before **and after**
reconciliation returns STALE_REVISION without address or provenance
when program, profile, owner or modification changes. The existing
GhidraHardwareFlowService analysis-epoch gate surrounds the new report.
No ephemeral process modification number is added to cross-process
GA-12 durable keys; contextual reports are never saved as complete
function CFG stages.

Java21 regressions exercise independent convergent/divergent outer
callers, unresolved pointer, incomplete caller, truncated rows,
missing/foreign source, duplicated CALL PC, Ghidra-revision changes
before/between gates and fail-closed Markdown. Genuine Ghidra 12.1.4
PUBLIC Java25 headless two-hop CPU32 synthetic CALL fixture verifies
that two conflicting and a third unknown A0 source yield INCOMPLETE
and no false global MMIO proof. Acceptance requires all exact-HEAD
Actions workflows, full extension compile and deterministic reports.
No Wyse, Precision, Supervisor, private ECU411, user project or Apply.

GA-02/03/12/18 remain PARTIAL; GA-14 deferred.


## GA-02/03/12/18 — 2026-11-09: sampled CALL-site consensus and revision barrier

The production one-hop source analyzer already resolves A/D context
separately at each fully decoded direct CALL and conservatively joins
predecessors; two-hop analysis also exists. Do NOT duplicate those
solvers. A new bounded *reporting-only* reconciliation class inspects
one callee STORE PC across independently observed direct caller sites.
It distinguishes **SAMPLED_AGREEMENT** (same address, width, optional
word and STORE kind), **SAMPLED_DIVERGENCE** (conflicting candidates),
**INCOMPLETE** (pagination, unknown alias, incomplete caller/callee,
missing/foreign/duplicate rows, unknown context), **NO_SAMPLED_CALLS**
and **STALE_REVISION**. Every result retains source CALL/STORE
provenance; even unanimous sampled contexts are explicitly MAY-source
observations, not universal callee effects or runtime execution.

The existing GhidraHardwareFlowService Hardware Analysis markdown now
includes a bounded, read-only Cross-CALL reconciliation section. It
reuses the already sampled decoded CALL/callee contexts and reports
only pairs with at least two sampled direct callsites; incomplete global
caller inventory suppresses agreement, and a 24-row budget is labeled
explicitly. The genuine Ghidra 12.1.4 PUBLIC headless call-context
fixture must show an INCOMPLETE row for a third caller with an
unproved A0, never sampled/global agreement.

A process-local HardwareAnalysisRevision gate must match both before
and after reconciliation. If Ghidra changes its analysis revision
while the reconciliation runs, it returns only STALE_REVISION, with
zero candidate provenance and no address. It never writes GA-12 cache
or Review/Apply state. Crucially, this does NOT modify the
cross-process durable function checkpoints or assume that the
imported executable SHA changes on Listing edits.

Java21 deterministic regression covers same/different callers,
multiple differing A0 values, truncated display, unknown pointer,
incomplete caller, foreign row, missing STORE, duplicate CALL PC,
profile/Program owner mismatch and revision transition between the
two gates. Existing Ghidra 12.1.4 PUBLIC / Java25 genuine headless
CALL-context and CodeBrowser/Xvfb regressions remain mandatory on
the exact final commit. No original ECU411 firmware, user projects,
local Wyse/Precision, Supervisor tests, runtime MCU claims or Apply.

GA-02/03/12/18 remain PARTIAL; GA-14 stays deferred.


## GA-02/03/11/12/18 — 2026-11-09: real branch join and live Ghidra revision

The existing isolated Ghidra 12.1.4 PUBLIC/Xvfb synthetic source
gains an actual decoded CPU32 function with conditional/unconditional
branch edges and conflicting A0 provenance: one path points to SIMCR
0xFFFA00, the other to CSBAR7 0xFFFA68. A single later indirect
MOVE.W does not prove either destination; the actual production
Listing/P-code CFG translator and the existing conservative join must
produce one unresolved source effect. The complete branch result is
persisted in JVM 1 and byte-compared with the retranslated result
after re-opening in JVM 2. CFG reachability remains a static
possibility, not a runtime branch choice or executed MMIO write.

Revision invalidation is exercised against a **real Ghidra Program
modification**, not an artificial increment: after independently
restoring durable function-stage evidence, the second CodeBrowser JVM
captures the existing process-local HardwareAnalysisRevision,
changes an annotation inside a transaction on the disposable source,
and verifies that the original revision no longer matches the
Program's actual modification counter. The production
HardwarePartialStageRunner is invoked with that revision-bound
stillCurrent gate: it must throw CancelledException and leave no
complete or incomplete stage for the changed Program. The transaction
is rolled back and the original branch CFG is checked again.

Deliberately do NOT inject ephemeral Ghidra modification numbers into
durable cross-JVM cache identifiers: they are not guaranteed stable
across process restart. Retain SHA-256, source/profile/CFG/budget
binding for disk stages; use the process-local revision for
in-flight analysis cancellation. This does not claim comprehensive
invalidation of every long-lived cache on arbitrary annotation edits.

Acceptance requires real Ghidra Java25 extension, actual Xvfb
CodeBrowser two-JVM regression, deterministic Java21 coverage and
all exact-HEAD GitHub Actions. No private firmware, original projects,
Wyse/Precision/Supervisor, or automatic Apply. GA-02/03/11/12/18
remain PARTIAL; GA-14 remains deferred.


## GA-02/03/12/18 — 2026-11-09: wrap-width overlap and multi-function pending CFG

**Candidate:** use the existing CPU32 modulo-24-bit byte intersection
solver to test isolated 8/16/32-bit writes around 0xFFFFFF -> 0x000000.
Track one-byte no-op for an unrelated word, a 16-bit spanning write
that invalidates the wrapped word, a 32-bit spanning write that
invalidates *both* high and low tracked words, and an unrelated SIMCR
word that must remain intact. A later complete aligned word can
re-establish its own value. These are static source candidates only.

**Durability:** the real Ghidra 12.1.4 PUBLIC CodeBrowser fixture now
stores TWO distinct incomplete typed worklists for separately decoded
CPU32 functions (0x60 and 0x80) in the same directory. Each stops after
two genuine translated CFG iterations. The first JVM verifies two
independent disk slots and no completed evidence. The second JVM
reopens the isolated project, re-translates both sources, compares
typed progress SHA-256, refuses changed source and MCU profile or
the other function's graph, resumes both through the production
HardwarePartialStageRunner (not cold fallback), compares complete
result bytes with independent cold solves, and commits both without
corrupting the other slot. This complements the existing longer
single-function 16-iteration real translated restart.

Acceptance requires source-only Java21 assertions, real synthetic
Ghidra 12.1.4 PUBLIC Java25/Xvfb two-JVM receipts, and exact-HEAD
GitHub Actions, followed by review and integration. A passing static
test does not prove actual MM mapping, runtime execution or ECU411
behavior. No private projects, Wyse/Precision or Supervisor worker.
GA-02/03/12/18 remain PARTIAL; GA-14 is deferred.


## GA-02/03/12/18 — 2026-11-09: real translated P-code interruption and byte overlap

The first full two-JVM regression for an **interrupted real translated**
CPU32 Listing CFG, not just an invented 96-node Step graph: the isolated
256-byte CodeBrowser source now contains a real 20-instruction function
(MOVEA.L immediate to A0, 17 NOP instructions, MOVE.W via A0, RTS).
The first Ghidra JVM decodes all instructions, translates them via the
production GhidraHardwareFlowService, executes one bounded 16-iteration
slice and persists the incomplete typed worklist. Incomplete progress
must not appear as completed Review/Apply source. The second independent
Ghidra JVM reopens the same isolated project, retranslates the source,
requires the exact worklist iteration count, verifies source/profile/
budget mismatch rejection, resumes the actual worklist using the
production HardwarePartialStageRunner and compares every encoded output
byte with a cold full fixed point. Only a complete result may replace
the pending cache slot.

A second genuine CPU32 function writes SIMCR as a full word, overwrites
the high byte with MOVE.B to the same effective address, then writes
another full word. The existing HardwareDataflow overlapping-byte model
must invalidate the previous complete register value after the byte
write, and reestablish a known word only after the final complete write.
This is **static** instruction/source evidence, not observed hardware
bus transactions, activation of MM, or execution on ECU411. The earlier
indirect-A0/unknown-A1 cases, corrupt checkpoints and 96-node
interrupted synthetic worklist remain independent tests.

Acceptance: full Java25 extension, real Ghidra 12.1.4 PUBLIC/Xvfb
two-JVM JSON receipts, exact-HEAD GitHub Actions, source SHA and
regression continuity. No Wyse/Precision/Supervisor, original firmware
or user projects. This advances but does not complete GA-02/03/12/18;
GA-14 remains deferred.


## GA-02/03/12/18 — 2026-11-07: actual CPU32 indirect MMIO, alias and restart

A cohesive source-only acceptance candidate extends the existing Ghidra
12.1.4 PUBLIC/Xvfb CodeBrowser fixture with two **real decoded CPU32**
functions. The first statically writes MOVEA.L #0x00FFFA00,A0, then
MOVE.W #0x40CA,(A0), then RTS. The second uses the same A0 source,
writes through an unknown A1 alias, then writes via A0 again. The test
does not run MCU instructions; it translates real Listing/P-code into
the existing bounded HardwareDataflow CFG, checks A0 propagation,
rejects resolution of the A1 write, and requires unknown-alias provenance
at the later A0 site. No claim of active SIMCR/MM follows.

Production translation now counts both direct output-to-RAM P-code
effects and indirect STOREs. If a source mnemonic hides multiple
underlying memory writes, lacks a verifiable memory effect, or its
independently provable P-code and Listing addresses disagree, the
instruction becomes a conservative unknown alias, not a published
single-register write. The pure Java21 suite adds ten source-consistency
assertions alongside the width-aware P-code constant suite.

Completed results for **both real translated CPU32 functions** are saved
in separate disposable GA-12 function-stage slots during the first
CodeBrowser JVM. A second actual CodeBrowser JVM reopens the project,
retranslates the same instructions, verifies byte-for-byte completed
stage equivalence, checks source/profile invalidation and compares a
digest across processes. The existing 96-node *translated synthetic*
interruptible worklist regression remains independent; this new case
does not claim full P-code worklist resumption or arbitrary CPU32
instruction coverage. Acceptance requires full Java25 extension and
all exact-HEAD GitHub Actions tests. No Wyse/Precision/Supervisor,
private ECU411 firmware, external AI or Apply is involved.

GA-02/03/12/18 remain PARTIAL after this candidate; GA-14 stays deferred.


## GA-02/03/12/18 — 2026-11-07: size-correct real P-code MMIO addresses

**Implementation candidate:** the existing genuine Ghidra Listing CFG
translator uses a pure Java, width-aware constant evaluator for COPY,
INT_ZEXT, INT_SEXT, INT_ADD and INT_SUB. It applies P-code input/output
varnode widths, computes signed extension from the input sign bit and
arithmetic overflow at the declared result width, and only then applies
the CPU32 24-bit external bus mask to a proven four-byte STORE pointer.
Unsupported operations, unknown values, incompatible widths and truncated
pointers stay UNKNOWN; a P-code instruction with multiple STOREs is still
unresolved and conservatively treated as an alias barrier. This does not
claim MCU MM or hardware execution.

**Regression:** independent Java21 source-only suite exercises 8/16/32/64-bit
sign extension, zero extension, arithmetic wraps, malformed widths,
unknowns and 24-bit address boundaries. The existing real synthetic
Ghidra 12.1.4 PUBLIC/Xvfb CodeBrowser two-JVM test additionally reads
the actual decoded Listing instruction at 0x20, requires exactly one
real P-code direct COPY-to-RAM effect for each synthetic SIMCR and SYNCR
write and resolves both source addresses through
the same production method in each JVM. Full Java25 extension and
all required exact-head CI must pass before integration.

**Limits:** this verifies one real synthetic instruction plus general
width semantics, not the complete P-code translation of every 68332
instruction, indirect runtime execution, hardware mapping or schema
migration. GA-02/03, GA-12 and GA-18 remain PARTIAL.


## GA-12/18 — 2026-11-07: typed worklist request/CFG identity guard

The existing durable function-stage loader now rejects a structurally valid
and correctly SHA-256-rehashed pending fixed-point state if its embedded
function entry or iteration budget differs from the requested one, or any
recorded state node is absent from the current translated CFG. These are
cache misses before invoking the solver, not uncaught stale-progress
exceptions. The valid worklist still resumes after a real second JVM
restart.

The isolated Ghidra 12.1.4 PUBLIC/Xvfb two-JVM regression uses nine typed
negative cases (six schema/state corruptions, wrong entry, wrong budget,
foreign graph node), each with fresh cold analysis checked against the
independently completed typed result. Checksum is corruption detection, not
authentication. This does not validate arbitrary genuine Ghidra P-code
translation or schema migrations; GA-12 remains PARTIAL and merge requires
full Java25 build and exact-HEAD CI.


## GA-12/18 — 2026-11-07: checksum-valid malformed interrupted worklist refusal

The existing two-JVM real synthetic Ghidra 12.1.4 PUBLIC/CodeBrowser
test now reproduces six malformed typed pending CFG states inside
**correctly rehashed** copies of the first JVM's real disk envelope:
unknown schema, iteration counter at the fixed-point budget, invalid
register, invalid 24-bit MMIO cell, successor absent from the state
map, and duplicate pending successor. Both pending and completed codecs
must refuse each file. The real stage runner must cold-recompute a
nontruncated result byte-identical to independent fixed-point analysis.
The untouched original worklist must still resume in a second Ghidra
JVM. This separates structural schema validation from simple SHA-256
corruption detection: a digest is not authentication of the writer.

This is model-free isolated regression, not an assertion of the complete
Ghidra P-code translation pipeline, old schema migration, real firmware
execution, MCU MM activation, or operator authorization. GA-12 remains
PARTIAL; full Java25 extension and exact-SHA CI are acceptance gates.


## GA-12/18 — 2026-11-07: corrupt interrupted worklist fail-closed regression

After the actual second-JVM restore test, disposable copies of its real
first-JVM partial stage are deliberately corrupted in three independent
ways: a flipped checksum byte, a truncated file and a file exceeding
the bounded store maximum. Both partial and complete codecs must refuse
every damaged stage. A real subsequent fixed-point runner invocation must
start cold, finish without truncation and produce the exact same typed
result as an independent cold analysis. The original valid checkpoint
remains untouched and must still resume in the second JVM.

This is isolated synthetic Ghidra 12.1.4 PUBLIC/Xvfb CI, not evidence of
full Ghidra P-code serialization, legacy schema migration, runtime MCU
execution or approved Apply. GA-12 and GA-18 remain PARTIAL until the
independent acceptance criteria in this roadmap are met.


## GA-12/18 — 2026-11-07: real two-JVM interrupted CFG fixed-point recovery

Acceptance candidate: a real **synthetic Ghidra 12.1.4 PUBLIC/Xvfb
CodeBrowser** starts a 96-node deterministic translated CFG worklist
keyed to the same isolated project's original import SHA-256, full
256-byte synthetic Program image, selected Listing instruction and
language. The first JVM is deliberately cancelled *after* it persists
a bounded incomplete fixed-point slice; this progress is **not**
complete evidence and cannot be loaded through the completed-result
codec. After first JVM exit, a genuinely new Ghidra process reopens
the same synthetic project and Program. The second process loads the
actual pending worklist, continues to a complete fixed point, compares
its typed result byte-for-byte with a cold analysis, verifies the
synthetic indirect MMIO address and saves a completed cache stage.

Negative assertions: changes to exact source input, analyzer generation,
MC68332-vs-generic CPU32 profile, language, translated CFG steps and
fixed-point iteration budget all **refuse** the old partial stage and
completed result. The durable stage store is the existing GA-12
implementation; no new cache system or privileged Apply flow is
introduced. Deterministic test receipts and extension build are
pinned to the precise GitHub SHA.

**Scope:** the translated 96-node CFG is synthesized for stable
fixed-point slicing, not 96 disassembled instructions in firmware;
the actual CodeBrowser/Program, full disposable 256-byte image and
Listing identity participate in input verification. This validates
the cross-JVM durable worklist protocol, not the complete Ghidra
P-code translation pipeline for arbitrary ECU411 firmware. The
latter and migration of all legacy analyzer/profile schemas remain
separate GA-12 acceptance criteria; do not mark GA-12 COMPLETE.


## GA-15/18 — 2026-11-07: bounded streamed ReAct evidence

**Candidate milestone:** the ReAct LLM callback paths now bound
stream accumulation to 128 KiB per iteration, 32 KiB for the GUI
preview and 16 KiB for reflection, and final synthesis is independently
capped. UTF-16 surrogate pairs, including pairs crossing callback boundaries, are not split. Any overflow marks the
shared `FindingsCache` as structurally source-incomplete and bumps the
pagination revision; no successful terminal ReAct result can claim
a *complete retained-evidence checkpoint* when source text was
discarded. Java21 deterministic 50k-chunk tests validate bounded
memory, revision invalidation, eviction survival and source-incomplete
prompt warnings; Java25 full Ghidra 12.1.4 extension and real
scripted Xvfb/CodeBrowser ReAct CI required on exact HEAD.

**GA-15 remains PARTIAL**: independent tool-specific paging,
large-context summarization quality and resumed interrupted
investigations require further acceptance. This is static and
model-free deterministic CI, not source completeness of ECU411.


## GA-12/15/18 — 2026-11-07: checkpoint ancestry and schema consistency

**Implementation candidate for independent reviewed task provenance:** new
`--parent` option on explicit CLI `agentic-checkpoint` records SHA-256 and
opaque run ID of a complete, verified prior checkpoint; new read-only
`agentic-lineage-verify` checks both checkpoints and the exact ancestry
without any live session, model access, tool rights or Apply authorization.
Reject missing/rewritten parent fields, same-run, incomplete/evicted,
wrong-firmware and rehashed forged-run cases. The isolated synthetic Ghidra
12.1.4 PUBLIC / Java25 second-JVM checkpoint must link back to the original
and the external post-exit CLI must validate that exact relationship.
Untrusted historical evidence metadata is bounded consistently across the
Java Saved Checkpoint importer and Python CLI: explicit nullable strings,
integral relevance and nonnegative timestamp.

**Audit:** checkpoint continuation from merged #218 is complete as a
read-only review milestone. GA-12 stays **PARTIAL**: interrupted function/
CFG/P-code stage persistence and recovery, analyzer cache migration across
schema/profile revisions and durable change provenance beyond Agentic
snapshots remain to be proved. GA-15 stays **PARTIAL**: broader tool-specific
pagination and long-context completeness and cancellation recovery still
need coverage. This package does not restart or restore an old LLM process;
nor does a checksum authenticate a source actor or establish firmware runtime
execution. Exact-head Java21/Python3, real synthetic Ghidra/Xvfb and full
Java25 extension CI are required before integration.


## GA-12/15/18 — 2026-11-07: end-to-end independent checkpoint continuation package

**Implementation candidate:** Import Saved Checkpoint from Query tab;
strict bounded canonical SHA-256 and complete-source validation with
the *currently open* Program import SHA; fresh new objective, chat ID
and READ_ONLY/8 policy; separate Submit and Approve Plan with no old
run/plan/session restoration. A real synthetic Ghidra 12.1.4 PUBLIC
CodeBrowser restarts in an independent JVM, then stages old untrusted
evidence in a new Query chat, separately approves a NEW scripted test
plan, runs one actual native read-only tool and persists a **new**
SHA-256-verified checkpoint. It must reject wrong firmware, corrupted
or incomplete saved evidence and not regrant old permissions. Exact-SHA
full Java25 extension build, real Ghidra/Xvfb, Java21/Python3 and all
existing regression workflows are required before merge.

**GA-12 status remains PARTIAL until the broader roadmap's persistent
analysis state, provenance/history, recovery and user-facing acceptance
criteria are independently audited.** This checkpoint continuation does
not restore model context or authorize Apply and does not validate legacy
CodeBrowser profile migration (#98).


## GA-12/15/18 — 2026-11-07: fresh CodeBrowser JVM source-identity regression

Candidate regression runs a complete first ReAct + private evidence snapshot,
closes its real synthetic CodeBrowser/JVM, and **starts a second Ghidra 12.1.4
PUBLIC application process** on the *same isolated Ghidra project and Program*.
In the new Swing tool it compares import SHA-256 and Program revision with
persisted checkpoint metadata, requires a fresh empty Agentic registry, refuses
old Review Draft without current live evidence and checks there is no pending
approved plan, running model or inherited Accept All/task policy. Later offline
CLI processes must still verify/read the SHA-256 checkpoint without granting
live resume. The comparison records whether the volatile modification number
matches or differs; neither outcome grants approval. GA-12/15 remain PARTIAL
until a deliberate user-driven new Review is re-established after restart.


## GA-12/15/18 — actual Swing Approve Plan and post-exit evidence test candidate

New deterministic Xvfb/Ghidra 12.1.4 regression covers the *actual*
JButton → production TabController → independent scripted ReAct route.
A third real ReAct invocation runs one read-only Ghidra tool after a
freshly supplied test-only plan; separate process verification of the
offline checkpoint after Ghidra exits is also checked with an explicit
nonresumability denial. This does not establish manual end-user approval
or live model restoration; GA-12/15 remain PARTIAL until all user workflows,
restart migrations, and source-identity requirements are complete.


## GA-12/15/18 — 2026-11-07: independent follow-up ReAct execution candidate

CI-only explicit fresh-plan approval marker now gates a **second real ReAct
execution** with the policy captured from the newly created Query chat. A
synthetic Ghidra 12.1.4 CodeBrowser checks no run before approval; after
approval it executes exactly one actual read-only native tool, observes new
Program registry generation, terminal SUCCESS, old-run/checkpoint rejection,
and unchanged firmware revision via authenticated CLI. This is a deterministic
CI substitute for the human review action, **not a real user-click approval**
or restored model conversation. GA-12/15 stay PARTIAL.


## GA-12/15/18 — same-Program Swing Query staging check (2026-11-07)

The read-only Review Draft's full evidence and SHA verification now feed a
real test of the production Query controller on the Swing EDT in isolated
synthetic Ghidra 12.1.4. The independent chat ID, disabled old session grants,
READ_ONLY / max 8 tool calls, untrusted Query text, and absence of automatic
planning or ReAct execution have explicit deterministic assertions. Approval
continues to require separate GUI Submit and Approve Plan; the fixture does
not invoke a real LLM or perform privileged Apply. Full CI and exact SHA are
required before integration; GA-12/15 remain PARTIAL.


## GA-12/15/18 — 2026-11-07: GUI import of independently reviewed Agentic evidence

Candidate: a bounded JSON Review Draft can be loaded via Query → Import
Review Draft only when its SHA and all live Program/run/evidence identities
match. Import stages **only new query text**, resets previous tool policy
to read-only with finite budget and requires independent **Submit** then
**Approve Plan**. No checkpoint or draft carries executable rights.
Java25 full extension + real synthetic CodeBrowser CI and deterministic
review-draft regression required on exact candidate SHA. Not LLM session
restore, not firmware runtime evidence. GA-12/15 remain PARTIAL.


## GA-12/15 — 2026-11-07 candidate: independently reviewed source handoff

New `agentic-review-draft` prepares a locally bounded, no-overwrite and
read-only review proposal from **fully matched live** synthetic Agentic
checkpoint evidence, with an entirely new operator-supplied objective.
It explicitly refuses inherited approval, tool permissions, plan and
LLM session state. Python3 regressions and real synthetic CodeBrowser
ReAct/JSON-RPC/CLI E2E verify safe creation, no-overwrite and forged
checkpoint rejection. The proposal is NOT an automatic new ReAct run;
GA-12/15 remain PARTIAL pending an explicit GUI-driven new Review gate.


## GA-12/15/18 — 2026-11-07 candidate: full live checkpoint content match

The local read-only Agentic preflight now compares every retained evidence
row with real live ReAct/CodeBrowser JSON-RPC pages under exact Program,
import SHA, run, terminal state, cache revision and completeness counters.
Actual synthetic Ghidra 12.1.4 PUBLIC GUI CI verifies CLI success and
denials of forged-but-rehashed rows, stale runs and invalid Bearer token.
A matching result remains `NEW_REVIEW_REQUIRED`: no model session replay,
no inherited tool authorization, no Apply. GA-12 and GA-15 still PARTIAL.


## 2026-11-07 — GA-12/15 resume preflight checkpoint identity

Candidate: explicit authenticated, read-only Agentic preflight compares a
locally SHA-256-verified retained-evidence checkpoint to the **currently
active** Program, import SHA-256, revision, run token, terminal outcome,
page-generation and completeness counters. The command never resumes
LLM state, tools or Apply and always requires new Review. Deterministic
Python3 tests cover matching, mismatched and stale cases. Ghidra 12.1.4
PUBLIC/Java25 full extension and real synthetic GUI/JSON-RPC CI must pass
at the candidate SHA before integration. GA-12/15 remain PARTIAL: this
only prepares a guarded handoff, not a full model-session restore.


## 2026-11-07 — GA-12/15 source completeness follow-up

Merged #206/#207 protect the identity and terminal lifecycle of Agentic runs;
merged #208 (7/7 exact-head Actions SUCCESS on
`0876b2b7905ad151e76df465345d3aa879b95558`) synchronizes
live textual findings views and prevents complete checkpoints after
single-field truncation. Next the extractor also marks skipped individual
lines >300 characters as structurally incomplete, not merely transcripts
exceeding scan/row limits. Java21 and actual isolated Ghidra 12.1.4
regressions must verify these boundaries on the candidate SHA. All remains
static/synthetic; no Supervisor or private ECU411 execution.

Status: **IN PROGRESS — integrated baseline 2026-11-06 (PR #198)**. Scope source: user-approved 2026-10-28 requirements (A–H, additional features 13.1–13.7, PDF/RAG, testing and Codex Supervisor integration).



## GA-15/18 — anulowanie, przełączenie Program i spóźniony callback (2026-11-07)

**Baza:** scalony PR #204, `master`
`2db426688f351fc9eba4675d23b317bcb51345c6`, po
6/6 workflow GitHub Actions SUCCESS dla dokładnego HEAD
`6db505a1e11a15c35bd54e1b0a42e5fcd40ef9f0`.

**GA-15 — PARTIAL, fail-closed przy anulowaniu:**
`ReActOrchestrator` publikuje callback anulowania związany z
**dokładnym aktywnym przebiegiem** w rejestrze dowodów.
Zmiana aktywnego Program w CodeBrowser natychmiast usuwa
jego odczytowy cache i żąda anulowania nadal aktywnego ReAct.
Stara callback cancellation NIE może anulować kolejnej sesji.
Zakończonej sesji nie anuluje się ponownie przy unieważnieniu.
`ReActResult.CANCELLED` raportuje faktyczną liczbę
wykonanych już narzędzi z dziennika ToolRegistry.
Anulowanie najpierw zapisuje terminalny wynik `CANCELLED`,
dopiero później powiadamia dostawcę LLM — dostawca może
bowiem wywołać `onError` synchronicznie już podczas
`cancelCurrentRequest()`. W takim wyścigu wynik ma
pozostać `CANCELLED`, nie `ERROR`.
Opóźnione callbacki LLM po zakończeniu run nie mogą ponownie
dopisywać dowodów, aktualizować UI ani wznawiać etapów
ReAct nawet jeśli inny run zresetował globalną flagę cancel.

**GA-18 — PARTIAL, pełna asercja CI:** dwa nowe scenariusze
na rzeczywistej, syntetycznej Ghidrze 12.1.4 PUBLIC
(Java25, CodeBrowser/Swing, Xvfb) testują:
(1) `RUNNING → CANCELLED → delayed model callback`, gdzie
wynik narzędzia `ga_get_current_address` jest już
zweryfikowany, ale ukończenie modelu celowo opóźnione;
(2) `Program A → Program B → Program A` podczas
`RUNNING`, gdzie API odmawia starych dowodów w obu
programach. W obu scenariuszach zewnętrzny proces
używa produkcyjnego Bearer JSON-RPC i `ghidrassist-agent`,
sprawdza brak reanimacji dowodów po opóźnionym callbacku,
status CANCELLED, brak zmian rewizji Program i dokładną
liczbę już wykonanych narzędzi. W scenariuszu ręcznego
anulowania wolno zapisać **niekompletny** checkpoint
do odczytu offline, ale nie podnosić go do statusu SUCCESS.
Dotychczasowy pozytywny scenariusz sukcesu pozostaje
regresją porównawczą. Dane wyłącznie syntetyczne; testy
nie używają prawdziwego modelu LLM ani prywatnego ECU411.

**Granice:** anulowanie nie cofa wcześniej wykonanych operacji
narzędzi, nie jest odwróceniem transakcji Apply i nie potwierdza
wykonania instrukcji MCU. ReAct/GA-15 i CI/GA-18 pozostają
PARTIAL do czasu testów dodatkowych klas narzędzi oraz
kontrolowanego wznowienia całej sesji modelu. Domyślną
ścieżką są GitHub Actions, bez starych lokalnych workerów,
Wyse/Precision i bez wznowienia Supervisora.

## GA-15 + GA-18 — pełny ReAct → HTTP JSON-RPC → CLI (2026-11-07)

**Baza:** zintegrowany PR #203 na `master`
`82169cbaf64c8ba255c8c141d566e7512f95b226` po **41/41
GitHub Actions SUCCESS** na testowanym HEAD
`c9e1dfd567e6f27ad567355fd848886b9ad79153`.

**GA-15 — PARTIAL, test end-to-end:** nowa izolowana regresja
uruchamia **rzeczywisty** `ReActOrchestrator` w pełnym
CodeBrowserze Ghidry 12.1.4 PUBLIC, z uprzednio zatwierdzonym
syntetycznym planem i restrykcyjną `ToolExecutionPolicy`.
ReAct wykonuje rzeczywiste, tylko-odczytowe narzędzie
`ga_get_current_address` poprzez `ToolRegistry`; jego wynik
dotyczy statycznego adresu Listing `0x00000020`. Jedynie
odpowiedź LLM jest deterministyczną atrapą z katalogu
**testów**, nie wymaga sieci, tokenów modelu ani OAuth.
Rejestrowany jest faktyczny cache ReAct, a nie ręcznie
wygenerowane wyniki registry.

**GA-18 — PARTIAL, fizyczne granice procesu:** zewnętrzny
`ghidrassist-agent` korzysta z produkcyjnego, opt-in,
Bearer-authenticated `127.0.0.1` JSON-RPC. Testuje stan
RUNNING (bez fałszywej kompletności), stan SUCCESS i rzeczywiste
wyniki narzędzia, stronicowanie, odmowę dla złego tokenu,
run-id i rewizji programu, następnie atomowy lokalny checkpoint
oraz weryfikację i odczyt offline bez sesji Ghidry.
Przy każdym kroku porównuje SHA-256 źródła, brak zmiany
rewizji Program i liczbę faktycznie wykonanych narzędzi
z raportem ReAct. Wszystkie dowody CI mają pochodzić
z jednego syntetycznego przebiegu i dokładnego SHA commita.

**Granice dowodu:** to prawdziwy kod ReAct, narzędzie i sieć
loopback, ale **nie** rzeczywisty model LLM, nie wykonanie
kodu ECU411, nie potwierdzenie aktywnych IRQ i nie pełne
wznowienie sesji AI. Dane prywatnego firmware, projekty
produkcyjne, OAuth, Wyse/Precision i stary Supervisor
pozostają nietknięte. Testowe konstruktorowe wstrzyknięcie
sterownika LLM jest package-private i niedostępne przez API.

**Bramki:** pełne `buildExtension` Java25, Ghidra
12.1.4 PUBLIC + CodeBrowser/Xvfb i rzeczywisty JSON-RPC/CLI,
istniejące regresje Java21, deterministyczne JSON/JUnit
i artefakty. GA-15/GA-18 pozostają PARTIAL do czasu
objęcia kolejnych złożonych narzędzi i rozszerzenia
kontrolowanego wznowienia sesji.

## GA-12 + GA-15 — odczytowy handoff Agentic przez Automation API (2026-11-06)

**Baza:** scalony PR #202 na `master`
`3c1ca550ba2a52ddf99043f1ffcc2def4b63c86c`, po 32/32
GitHub Actions SUCCESS na dokładnym HEAD
`2962f4df3847ec9d7c1fae7f78892d67a2e3eb1f`.

**GA-15 — PARTIAL:** istniejący `ReActOrchestrator` udostępnia
własny, rzeczywisty (nie wygenerowany na potrzeby RPC) `FindingsCache`
do odczytu przez `agentic.findings.page`, z ograniczeniem do
konkretnego obiektu Ghidra Program, rewizji, SHA importu i unikalnego
przebiegu analizy. Porządek stron i kompletność źródeł opierają się
na wersjonowanej paginacji z #202; brak odczytu innych projektów
i mieszania dwóch przebiegów Agentic. Publiczna modyfikacja rankingu
oraz dopisywanie wyników unieważniają stare strony. RUNNING,
CANCELLED, ERROR, MAX_ITERATIONS i MAX_TOOLS nie dają potwierdzenia
ukończonej analizy. API jest lokalne, Bearer-authenticated i
`read_only`; nie uruchamia LLM ani Apply.

**Ochrona zmiany aktywnego Program (GA-12/15):** przełączenie
CodeBrowser na inny Program unieważnia wcześniejsze strony
Agentic. Nawet ponowne otwarcie pierwotnego Program z tym samym
SHA i rewizją nie przywraca starych wyników; konieczne jest
rozpoczęcie nowego przebiegu analizy. Obejmuje to również
zwalnianie wtyczki. Aktywny proces ReAct nie jest tym
mechanizmem przerywany, a jedynie przestaje być źródłem
dostępnych przez API dowodów dla starego Program.
Regresja powinna korzystać z rzeczywistego CodeBrowser/Xvfb
z dwoma izolowanymi syntetycznymi programami Ghidry.

**GA-12 — PARTIAL:** polecenie
`ghidrassist-agent agentic-checkpoint --output ...` pobiera
spójny komplet *zachowanych* stron rzeczywistego Agentic i
atomowo tworzy prywatny lokalny plik JSON (0600) z SHA-256,
licznikami utraty źródeł i jednoznacznym statusem.
Istniejących plików nie nadpisuje, nie wykonuje uploadu
i nie wznawia modelu. To trwały **handoff dowodów**,
nie pełny checkpoint LLM, sesji MCP ani uprawnienie do
odtworzenia narzędzi bez nowego Review. Zapisane dowody
można przeglądać offline poleceniem
`agentic-read --input PLIK --offset N --limit 1..100` po
sprawdzeniu SHA-256, bez działającego API i bez ponownej
analizy; status kompletności dotyczy tylko zachowanych źródeł. Dalsze zadania:
sterowana i bezpieczna kontynuacja pełnych sesji modelu,
przekazywanie wszystkich długo stronicowanych narzędzi
oraz weryfikacja kompletności planów poza cache ReAct.

**Bramki:** Java21 brak przecieków między Program, rewizją,
przebiegiem i ograniczeniem budżetu, Python3 atomowy eksport
bez nadpisywania i przy zmianie źródeł; pełny build Ghidra
12.1.4 PUBLIC/Java25 i rzeczywisty syntetyczny Program w
Ghidrze headless, bez modelu AI. Wyniki przypinać do
dokładnego commita SHA. Tylko izolowane dane syntetyczne,
bez Wyse/Precision, bez restartu zatrzymanego Supervisora.


## GA-12 + GA-15 — odrzucanie niepełnych checkpointów i stronicowanie Agentic (2026-11-06)

**Baza:** PR #201 scalony do chronionego `master`
`585b2efe450364b0e73fa17aa1ec8119ab102ecb`,
po 57/57 Actions SUCCESS na SHA
`1e9fc9a7127921043dd08fcd2bd1cfd8e0a15a4d`.
GA-06/11 pozostają PARTIAL: analiza VBR jest tylko statyczna.

**GA-12 — PARTIAL:** odczytowy, opt-in zapis raportu CFG jest
odtwarzalny tylko po dopasowaniu pełnej tożsamości programu
i po walidacji `HardwareDurableCfgReport.eligibleForCompletedRestore`.
Poprawny format/suma kontrolna NIE wystarcza: `limited`,
`!cfgReviewComplete`, `cfgOmitted>0`, `pointersOmitted>0`
albo przekroczony limit tekstu uniemożliwiają użycie
zapisanej migawki jako kompletnej. Zarówno ścieżka zapisu,
jak i przywrócenia egzekwuje tę samą politykę. Dekodowanie
historycznej niepełnej migawki nadal jest możliwe w testach;
nie daje uprawnienia do jej uznania za ukończoną analizę.
Dalsze prace: trwałość częściowych faz i pełnej sesji.

**GA-15 — PARTIAL:** `FindingsCache.page(offset,limit)`
udostępnia deterministyczne strony (maks. 100) zachowanych
źródłowych findings, z kopiami tylko-do-odczytu, wersją
migawki, pełnym licznikiem przyjętych i odrzuconych
przez budżet wyników oraz flagami `sourceIncomplete`,
`hasMore`, `complete`. `page(offset,limit,revision)`
odmawia łączenia stron z różnych wersji analizy.
`complete=true` jest dopuszczalne tylko gdy nie ma
pominiętych wyników, skróconego źródła ani ukrytej
części listy. Zachowana jest dotychczasowa kolejność
wg trafności i niezmieniona polityka redukcji kontekstu.
Dalsze prace: kontrolowane paginowanie wszystkich
złożonych narzędzi Agentic i trwałość sesji modelu.

**Wymagany odbiór:** Java21 regresja dekodowalnych lecz
nieuprawnionych snapshotów, granic paginacji, odrzucenia
starego tokenu wersji oraz brak fałszywego kompletnego
dowodu po evikcji; pełny Ghidra 12.1.4 PUBLIC Java25 build;
prawdziwa syntetyczna Ghidra headless (oddzielne JVM)
z zapisem i bezpiecznym przywróceniem ukończonego etapu
CFG. Wyniki GitHub Actions przypiąć do **dokładnego SHA**,
zamiast nadpisywać historyczne checkpointy. Tylko kopie
syntetyczne; bez Wyse/Precision i zatrzymanego Supervisora.

## GA-06 + GA-11 — jawna tożsamość MC68332 przy relokowanych wektorach (2026-11-06)

**Baza:** PR #200 scalony do `master`
`352af8aa742ebfcae7a37b13526438ef2fd991b8` z **45/45
GitHub Actions SUCCESS** na HEAD `16f1900f1d1e047a166ada4dfcf7d8f181980a76`.
GA-05/08 pozostają PARTIAL poza bezpiecznym nazewnictwem istniejących
typowanych wskaźników.

**GA-06 — PARTIAL, kontrola źródła urządzenia:** funkcja odczytu
relokowanych tablic VBR ma teraz **obowiązkowy argument profilu**
`HardwareProfiles.Profile` i odmawia bez jawnie wybranego, konkretnego
MC68332. Ogólna `CPU32` nie dziedziczy ograniczenia adresów MCU24
ani etykiet źródeł MC68332. Raport źródłowy wskazuje
`MC68332UM` (Motorola 1995), przypięty SHA-256 oryginalnego PDF
NXP `02c2cb99738dd45a785798bba3e7dcc34bb0d54fb5fba42900e6ecb8356bf28a`
i wyraźną granicę: lokalna kopia RAG nie jest uwierzytelniona.
Nie utożsamia to źródła z wykonaniem instrukcji lub fizycznym MCU.

**GA-11 — PARTIAL, klasyfikacja statycznych źródeł ISR:** w
odczytowych, jawnie wybranych tablicach MOVEC-to-VBR rozróżnia się
`OUTSIDE_SELECTED_MCU24_RANGE` i `UNMAPPED_TARGET`.
Wartości 32-bitowe poza `0x000000..0xFFFFFF` nie stają się
kandydatami funkcji/ISR, ale w generycznej tablicy CPU32
pozostają danymi 32-bitowymi. Nie zmieniono interpretacji obrazowej
tablicy spod adresu zero. Raport zachowuje liczniki adresów spoza
MCU24 oraz `runtime VBR UNKNOWN`.

**Bramki odbioru:** Java21 rozdzielone liczniki/negatywne przypadki;
pełny build Ghidra 12.1.4 PUBLIC / Java25; rzeczywisty
syntetyczny program w Ghidrze z `MOVEC D0,VBR`, tablicą pod
`0x800`, wskaźnikiem poza MCU24 `0x01000000`,
odmową dla `cpu32Family()`, rozpoznaniem exact-entry,
interior i odd, bez modyfikacji bazy podczas raportowania;
pełne GitHub Actions przypisane do dokładnego SHA. Brak
dowodu wykonania MOVEC, aktywnej tablicy VBR/IRQ, działania ISR,
zatrzaśniętego MM czy fizycznej mapy magistrali.
Nie uruchamiać lokalnych testów Wyse/Precision i Supervisora.
GA-06/11 pozostają PARTIAL do czasu dalszej walidacji profili,
pośrednich celów ISR i ścieżek rozruchowych.

## GA-05 / GA-08 — istniejące wskaźniki w rzeczywistej Ghidrze (2026-11-06)

**Baza:** scalony [PR #199](https://github.com/bogkom/GhidrAssist/pull/199)
na `master` `a820736ce660a96208b0860fb8fdb6ff12cef9d7`,
po 43/43 GitHub Actions PASS na HEAD
`fd818241ba13c9e93d34094dc4c1a67e384dbe71`. GA-13
nadal PARTIAL (odczytowy audyt rekordów Apply, bez pełnej
historii decyzji i autora).

**GA-05 — rozszerzony zakres Review/Apply/Undo, PARTIAL:**
oddzielny `Review pointers...` wyświetla wyłącznie rzeczywiste
`Function.getParameters` i `getLocalVariables` Ghidry; każda
pozycja domyślnie *niezaznaczona*, dwa jawne potwierdzenia.
Apply dopuszczalny tylko przy spójnej rewizji, tożsamości Program
i wybranym MC68332; rewaliduje komplet listy i adres/ordinal/storage
pola w jednej transakcji z możliwością Undo/Redo. Konflikty
i zmiana/zanik zmiennej powodują pełny rollback.

**GA-08 — rozszerzony zakres, PARTIAL:** niezależnie od
czysto statycznych ról rejestrów A0–A7 możliwe są neutralne,
tylko typowane podpowiedzi dla **istniejących** zmiennych
wskaźnikowych i argumentów, o nazwach domyślnych Ghidry.
Nie są to dowody semantyki MMIO ani automatycznie utworzone
Decompiler HighVariable; nazwy ręczne, nieznane storage,
auto-parametry i typy niewskaźnikowe pozostają nietknięte.
Nadal brakuje analizy zakresów życia wskaźników, ustalenia
HighVariable identity, semantycznych nazw parametrów i
zmiennych bez pewnego typu.

**Bramki CI:** Java21 deterministyczna polityka,
pełny build Ghidra 12.1.4 PUBLIC/Java25 i rzeczywisty
syntetyczny Function DB z dwiema zmiennymi wskaźnikowymi,
zatwierdzony Apply, Undo, Redo oraz odmowa przy nieaktualnej
rewizji, błędnym storage i kolizjach. Test ma działać wyłącznie
w GitHub Actions na izolowanych projektach; bez Wyse/Precision
i zatrzymanego Supervisora. Wyniki przypiąć do dokładnego HEAD
jednego PR. **Nie oznaczać GA-05 ani GA-08 jako DONE**
przed domknięciem ich pełnych wymagań.

## GA-13 — przegląd i audyt potwierdzonych operacji (2026-11-06)

**Baza:** scalenie [PR #198](https://github.com/bogkom/GhidrAssist/pull/198)
do chronionego `master` `b66d0b33b0611a29ea895385b713831a0db2728b`.
Dokładny HEAD PR #198 `7d3721aea072a76b3fa49fa4b7dad658daca024e`
zaliczył **41/41 GitHub Actions SUCCESS**, w tym
Ghidra 12.1.4 PUBLIC / Java25, rzeczywistego syntetycznego
CodeBrowsera i niezależny oficjalny MC68332UM PDF SHA-256.
GA-10/16 pozostają PARTIAL poza statycznym SIMCR/SYNCR
oraz autentycznością kopii z NXP.

**GA-13 — zakres pakietu do zatwierdzenia w CI:** zbiorczy,
w pełni odczytowy audyt wszystkich dotychczas zapamiętanych
wersjonowanych rekordów zatwierdzonego Rename, bez importu/
edycji firmware. Rekordy Ghidra Program Options są korelowane
z aktualnymi Function, Name, SourceType, oryginalnym SHA
i rewizją Program. Wynik wprost odróżnia
`CURRENT_APPROVED_NAME`, `NAME_CHANGED_AFTER_APPROVAL`,
`FUNCTION_MISSING`, `SOURCE_CHANGED`, `SOURCE_UNVERIFIED`
oraz `SOURCE_TYPE_CHANGED`.
Uszkodzony lub nierozpoznany rekord, duplikat albo nadmiar
nie mogą tworzyć pozornego kompletnego audytu.
GUI dodaje `Rename audit CSV...` niezależnie od Analyze;
po dialogu Save/Overwrite następuje ponowna kontrola
Program i całej migawki. CSV ma ochronę formuł Unicode
i ograniczenia rozmiaru zgodne z istniejącym GA-13.

**Kryteria CI:** Java21 kodek potwierdzeń i eksport CSV,
pełny build Ghidra **12.1.4 PUBLIC / Java25**,
rzeczywisty syntetyczny test dwóch FunctionManager nazw
i źródeł w ramach jednej transakcji Apply/Undo/Redo,
oraz dwuprocesowy restart Ghidry (zapis/odczyt Options)
z asercjami audytu i braku zmiany rewizji podczas odczytu.
Dokładne HEAD SHA, ci PASS/FAILED i ograniczenia publikować
w jednym PR. Nie wykonywać testów Wyse/Precision ani
zatrzymanego Supervisora. Ochrona Review/Apply/Undo bez zmian.

**GA-13 — nadal PARTIAL:** odczyt zatwierdzonych wpisów
nie jest niezależną, nieusuwalną historią odrzuconych
propozycji, operacji Undo ani autorstwa człowieka/AI.
Zwykłe Ghidra Undo usuwa także rekord; bez osobnego
mechanizmu autoryzowanego journalingu nie można twierdzić
inaczej. Nowy CSV nie jest wejściem do Apply.

## Obowiązujący checkpoint — GA-10/16 źródłowe SIMCR/SYNCR i PDF (2026-11-06)

**Baza:** [`master` po PR #197](https://github.com/bogkom/GhidrAssist/commit/d401e42178d88a7fe98f77dee8791aeddfabec0f).
Poprzedni [#196](https://github.com/bogkom/GhidrAssist/pull/196)
(HEAD `499fda6ffc621ec6acb8e58f758a6cababea62c7`: **35/35 CI PASS**)
domknął statyczny GA-04, a [#197](https://github.com/bogkom/GhidrAssist/pull/197)
(HEAD `c728bd0b91b30f1afd07fcf2dd2690fd20f3ec29`:
**42/42 CI PASS**, real CodeBrowser/Xvfb) domknął przyjęte
zakresy GA-07 i GA-09. Osobnych Actions PASS na SHA merge nie
stwierdzono; dowody pozostają na dokładnych HEAD PR.

**GA-10 — PARTIAL:** rozszerzenie odczytowego dekodera MC68332
o **5 dodatkowych SIMCR** (EXOFF, FRZSW, FRZBM, SLVEN, SHEN) obok
MM, SUPV, IARB oraz 7 pól SYNCR; tylko pełny, dosłowny `MOVE.W`,
bez reset-state i aktywnego MCU. Rejestry bez wiarygodnych masek
i pola statusowe SLIMP/SLOCK nadal są UNKNOWN. Fizyczne strony
D-5=219, D-6=220, D-7=221 są identyfikowane jawnie.

**GA-16 — PARTIAL:** `HardwareBitfieldSourceLedger` zawiera
15 ograniczonych wierszy *claim-only* rejestr/pole/maska/strona,
z URL dokumentu, deklaracją wydania Motorola 1995, przypiętym
SHA-256 oficjalnego PDF (`02c2cb99738dd45a785798bba3e7dcc34bb0d54fb5fba42900e6ecb8356bf28a`)
i wyraźną granicą **niezweryfikowanej lokalnej kopii RAG**.
Wiersze są częścią Full Evidence, Markdown eksportu i aktualnego
kontekstu RAG, który oznacza pominięte odsyłacze. Dedykowana
[bramka PDF Actions #42233819507](https://github.com/bogkom/GhidrAssist/actions/runs/42233819507)
przeszła porównanie SHA-256 bajtów z NXP, 265 stron i ekstrakcję
D-5/D-6/D-7 (fizyczne 219/220/221) na publicznym runnerze.
Sam parser etykiet nadal nie uwierzytelnia dowolnego lokalnego PDF;
pełny import i ekstrakcja innych tabel nie są gotowe.

**Kryteria odbioru pakietu:** Java21 regresje masek/UNKNOWN,
physical-range parser, stały field ledger i RAG; rzeczywisty
izolowany CodeBrowser/Xvfb z potwierdzeniem widoczności pól
oraz przekazania cytowań do RAG; pełny build Ghidra
**12.1.4 PUBLIC / Java25**; niezależny hash-pinned
publiczny PDF (jeśli pobranie dostępne); dokładny HEAD SHA,
raport CI i checkpoint w tym samym PR. GA-10/16 nie otrzymają
DONE za pokrycie tylko SIMCR/SYNCR lub parsowanie stron.
Nie używać prywatnych firmware, projektu ECU411, lokalnych
testów Wyse/Precision ani zatrzymanego Supervisora.

## GA-07 / GA-09 — pakiet odbiorowy: spójny report, MMIO GUI i Automation API (2026-11-06)

**Baza:** `master` `16635c85dce136bf3902ad22bab01c080cf84d06`,
po zintegrowanym [PR #196](https://github.com/bogkom/GhidrAssist/pull/196)
(na HEAD `499fda6ffc621ec6acb8e58f758a6cababea62c7`:
35/35 Actions SUCCESS). GA-04 w przyjętym statycznym zakresie
MC68332 jest **DONE**; fizyczna mapa i wykonanie pozostają UNKNOWN.

**GA-07 — kandydat do DONE po dowodach CI:** raport 3-częściowy
i Full Evidence składają się teraz w jeden walidowany kanoniczny
Markdown używany przez GUI/eksport i pamięć podręczną AI/RAG.
Brak którejkolwiek części musi zablokować publikację. Eksport ponownie
sprawdza rewizję Program po modalnym wyborze i potwierdzeniu nadpisania
pliku, aby nie zapisać starego raportu. Rzeczywista izolowana Ghidra
w GitHub Actions ma sprawdzić identyczność widocznego Overview,
Full Evidence i opublikowanego Markdown oraz faktyczne dołączenie
źródeł SIMCR do kontekstu RAG. Przepływ pozostaje statyczny i
odczytowy; brak dowodów fizycznego MM/CS/ISR i wykonania.

**GA-09 — kandydat do DONE po dowodach CI:** jeden deterministyczny
algorytm filtrowania i limitowanej paginacji źródłowych rekordów
MMIO zasila zarówno sortowalny explorer Swing, jak i JSON-RPC
Automation API. Wybór w sortowanej tabeli musi być przeliczany
z indeksu widoku na indeks modelu przed Go To Listing. Filtr
pozostaje niezależny od wielkości liter, zachowuje całkowitą liczbę
dopasowań, obsługuje stronę poza końcem oraz odrzuca nieprawidłowe
limity. Przejście do Listing nadal wymaga tej samej rewizji i
tego samego Program. Test rzeczywistego CodeBrowsera/Xvfb powinien
potwierdzić nawigację, odmowę po zmianie programu i zgodność
MMIO Automation API z widocznym wierszem. Nie uruchamiać
historycznych testów Wyse/Precision ani Supervisora.

**Kryteria zamknięcia GA-07/09:** deterministyczne regresje Java21,
pełna kompilacja rozszerzenia Ghidra 12.1.4 PUBLIC / Java25,
odrębny rzeczywisty syntetyczny CodeBrowser/Xvfb, brak FAILED CI,
zapisane dokładne HEAD SHA i ograniczenia w PR.
GA-07/09 otrzymają DONE dopiero po weryfikacji tych dowodów;
oryginalny firmware ECU411, projekt użytkownika i autoryzacja
Review/Apply/Undo pozostają nienaruszone.

## GA-04 / GA-07 — pakiet odbiorowy: kompletna tabela źródłowa CS (2026-11-06)

**GA-04 — zakres odbiorowy DONE po zaliczeniu pełnego CI na HEAD pakietu:** dla
jawnie wybranego MC68332 raport przedstawia dwanaście odrębnych pozycji
CSBOOT i CS0–CS10; tabela warunkowa pokazuje zakres START/END/SIZE lub
`UNKNOWN`, niezależne CSBAR/CSOR i współdzielone CSPAR0/1 oraz stan
kwalifikacji wyłącznie dla lokalnych dowodów funkcji i okna MM.
Sprzeczne literały CSBAR, zapisy o nieznanej wartości i same CSPAR
nie mogą tworzyć okien; mimo to obecność źródeł CS zachowuje dwanaście
wierszy `UNKNOWN`. Wszystkie słowa wejściowe muszą być pełnymi wartościami
16-bitowymi (0..0xFFFF), bez cichego maskowania. Dla CPU32 bez jawnego
modelu MC68332 nie ma dekodowania tych okien. Brak dowodu rzeczywistego
wykonania, MM latch, fizycznej mapy, pinu ani uprawnień Apply/Undo
nie jest błędem zakresu: nie należą do statycznego kryterium GA-04.

**GA-07 — nadal PARTIAL:** trójczęściowy Overview zachowuje podział
inicjalizacja / historia rejestrów / Chip Select i dodatkowo prezentuje
dwanaście wierszy wyłącznie **liczby źródeł zapisów** CSBAR, CSOR oraz
współdzielonych CSPAR; wynik 0/0 oznacza brak obserwacji w Listing/XREF,
nie nieobecność układu. Zestawienie nie łączy wartości z różnych funkcji,
gałęzi i MM; szczegółowe raporty, eksport Markdown i RAG otrzymują
tę samą parę `overviewMarkdown + detailsMarkdown` bieżącej rewizji.
Przed formalnym DONE GA-07 nadal wymagane są odrębne testy spójności
rzeczywistego GUI, eksportu i RAG w zakresie pełnych dowodów.

**Dowody do odbioru:** `ChipSelectTableSelfTest` (12 wierszy,
CSBAR/CSOR/CSPAR, zakresy, brak danych, konflikt, niepoprawne słowa),
`HardwareReportOverviewSelfTest` (12 wierszy źródeł, brak dziedziczenia
MC68332 przez CPU32), wspólne GitHub Actions Java21, pełny build
Ghidry 12.1.4 PUBLIC / Java25 i rzeczywiste syntetyczne testy Ghidry.
Dokładny HEAD, statusy CI oraz merge SHA muszą zostać zapisane w PR
po wynikach. Brak lokalnych testów Wyse/Precision i starego Supervisora.

## Obowiązujący checkpoint — 2026-11-06 (GA-02/03/11 CALL target validation)

**Chroniony `master`:** [`e3c01d8af52509118d27de6588c4607d220122ba`](https://github.com/bogkom/GhidrAssist/commit/e3c01d8af52509118d27de6588c4607d220122ba), po scaleniu [PR #194](https://github.com/bogkom/GhidrAssist/pull/194). Poprzednie checkpointy poniżej są historyczne.

**GA-02/03/11 — CZĘŚCIOWO.** `HardwareCallEffects.FunctionNode` odrzuca teraz ujemne i `null` bezpośrednie cele CALL tak samo jak wadliwe wejścia funkcji. Poprawny nieujemny, ale nierozpoznany cel pozostaje `UNKNOWN`, bez tworzenia globalnej osiągalności RESET/ISR ani negatywnego dowodu braku STORE/VBR.

**Testowany HEAD #194:** `bd9aacefdc93a24b129a5fafa3a92d9c5193ca6e` — **28/28 GitHub Actions SUCCESS**: Java21 source regression, pełna kompilacja Ghidry **12.1.4 PUBLIC / Java25**, rzeczywista izolowana syntetyczna Ghidra i bramki bezpieczeństwa. **Merge SHA:** `e3c01d8af52509118d27de6588c4607d220122ba`; brak odrębnego CI PASS przypisanego do merge SHA w momencie checkpointu. Dowody i ograniczenia zapisano w PR #194.

Issue [#106](https://github.com/bogkom/GhidrAssist/issues/106) OPEN (0 zgłoszeń); #98 pozostaje osobnym zadaniem migracji CodeBrowser. Nie uruchomiono Wyse/Precision, zatrzymanego Supervisora ani prywatnych projektów/firmware ECU411. Statyczne MAY, MM0/MM1, aktywne VBR/IRQ, fizyczne CS i prawa Review/Apply/Undo pozostają rozdzielone.

**Wszystkie GA-01–GA-18 nadal W ROZWOJU; GA-14 ODŁOŻONE.** Następne: GA-01/02/03/11 — konserwatywna obsługa nieznanych wywołań i skutków RESET/VBR/ISR; GA-06/10/16 — weryfikowalne PDF/edycja/digest/strona; GA-12/15 — kompletność dowodów i trwałość checkpointów; GA-17/18 — CI/Automation API.

## Obowiązujący checkpoint — 2026-11-06 (GA-01/02/03/11 report and vector source guards)

**Chroniony `master`:** [`41f42238a9dbe79c23959b533492be9c8dd20377`](https://github.com/bogkom/GhidrAssist/commit/41f42238a9dbe79c23959b533492be9c8dd20377), po scaleniu #192.
Starsze sekcje są zachowanymi historycznymi checkpointami, nie aktualnym HEAD.

| Pakiet | Dokładny HEAD PR | Actions na HEAD | Merge SHA |
|---|---|---|---|
| [#190](https://github.com/bogkom/GhidrAssist/pull/190) — walidacja niekompletnych rekordów SIMCR/MM MAY | `6afc2ce0016f44673e3db56ffadfcef450347494` | **25/25 SUCCESS** | `62ea1c9a23e51525ef401649622239f58615e8cb` |
| [#191](https://github.com/bogkom/GhidrAssist/pull/191) — odrzucenie wskaźników wektorów poprzedzających zadeklarowaną funkcję | `e0d53cd0cfd97c7b1482331f7f83a1bfa2e3f626` | **25/25 SUCCESS po retry** | `dfb989c5b3545a55d4dcbfa87930cd5cf52a7f97` |
| [#192](https://github.com/bogkom/GhidrAssist/pull/192) — walidacja liczników i źródeł STORE/VBR MAY | `41d020bb135de37a1f05a02bb06e5ada72440da0` | **25/25 SUCCESS** | `41f42238a9dbe79c23959b533492be9c8dd20377` |

Wszystkie trzy HEAD PR przeszły deterministyczne regresje Java21, pełne
buildy rozszerzenia Ghidra **12.1.4 PUBLIC / Java25** i inne przypisane
workflow rzeczywistej syntetycznej Ghidry. Na osobnych SHA merge #191
i #192 nie zarejestrowano odrębnych przebiegów Actions — nie oznaczamy
więc ich jako dodatkowego CI PASS. #191 miał pierwotnie 24/25 SUCCESS:
jedyny błąd pochodził z **HTTP 429 Maven Central**, przed uruchomieniem
syntetycznej Ghidry. Ponowiono wyłącznie nieudany job na niezmienionym
SHA, zakończony SUCCESS. Przyczyna i wynik zapisane w PR.

**Status funkcjonalny: CZĘŚCIOWO.** Sprzeczne rekordy dowodów MAY
nie są tolerowane; wskazanie wektora do wnętrza funkcji nie może
poprzedzać jej wejścia. Nie tworzy to nowej krawędzi bezpośredniego
CALL ani rzeczywistej osiągalności RESET/ISR. Wartości MM0/MM1,
aktywne VBR/IRQ, wykonanie STORE i fizyczne CS pozostają nieznane.
Review/Apply/Undo nadal wymagają oddzielnej autoryzacji.

[Issue #106](https://github.com/bogkom/GhidrAssist/issues/106) jest
OPEN (0 zgłoszeń), #98 pozostaje osobną luką CodeBrowsera.
Nie wznowiono lokalnych testów Wyse/Precision ani starego Supervisora,
nie modyfikowano prywatnego firmware ani projektu ECU411.

**GA-01–GA-18 nadal W ROZWOJU; GA-14 ODŁOŻONE.** Dalsze priorytety:
GA-01/02/03/11 — rozdzielanie lokalnych MAY od dowodów statycznego RESET,
niepewnych CALL, VBR i ISR; GA-06/10/16 — autentyczna edycja, strona i
SHA-256 lokalnej kopii PDF; GA-12/15 — kompletność dowodów i checkpointy;
GA-17/18 — CI i Automation API.

## Obowiązujący checkpoint — 2026-11-06 (GA-02/03/11 computed JSR MAY)

**Chroniony `master`:**
[`ff7f831f8576794ad89d14047b81cda3a939a371`](https://github.com/bogkom/GhidrAssist/commit/ff7f831f8576794ad89d14047b81cda3a939a371).
Poprzednie wpisy są historycznymi checkpointami, nie bieżącym HEAD.

**GA-02/03/11 (CZĘŚCIOWO):** Po zintegrowanych #185 i
[#187](https://github.com/bogkom/GhidrAssist/pull/187)
potwierdzone instrukcjami CPU32 pośrednie `MOVEA.L #imm,An`
+ `JSR (An)` nie są bezpośrednimi krawędziami grafu
RESET/ISR. #187 pokazuje oddzielnie ogólne możliwe skutki
pamięci/VBR dla celu takiego wywołania, zachowując
`UNKNOWN` i limit źródeł.

**Zweryfikowana integracja #187:** HEAD
`c908bab9c673166c0ac2b619aad2af3e23fa72f6`,
**52/52 GitHub Actions SUCCESS**; merge
`8fcf2abeddf11b9982061bed8f957d466df45033`,
**15/15 SUCCESS**, identyczne drzewo
`77ea168b8479d6e0f69f80dc3638239e50378b60`.
Oba commity przeszły pełną kompilację
Ghidry **12.1.4 PUBLIC / Java25**; HEAD również realną
syntetyczną Ghidrę CPU32 i Java21.

**Nowa integracja [#188](https://github.com/bogkom/GhidrAssist/pull/188):**
odróżnia ogólny P-code/Listing `STORE` od osobnego
`STATIC_MAY_MM_LOW_BYTE`, `UNKNOWN` lub
`NOT_OBSERVED_IN_BOUNDED_SOURCE` w ścieżce
bajtowo potwierdzonego pośredniego JSR do MC68332.
Ponownie wykorzystuje istniejący transytywny,
ograniczony graf `HardwareInterproceduralMmEffects`.
Brak przypisania wykonania, aktywnego `MM`,
bezpośredniego CALL, RESET/ISR, VBR, fizycznej mapy CS
czy praw do Review/Apply/Undo. Limit 16 źródeł
jest jawny, pominięcia i niepewność zachowane.

**Dokładny HEAD #188:**
`2aba6d4d1542a843cfd7e6c303e532badd1a0d3a`,
**66/66 GitHub Actions SUCCESS**, Java21, pełny build
Ghidry 12.1.4 PUBLIC/Java25 i rzeczywiste izolowane
testy `indirect-adjacent` i `indirect-bounded`.
**Merge SHA:** `ff7f831f8576794ad89d14047b81cda3a939a371`,
**16/16 GitHub Actions SUCCESS**, w tym pełna kompilacja
oraz testy CPU32, RESET i computed CALL. Drzewo Git
HEAD/merge **identyczne**:
`640be531ae7bae27d0ec90603b8cbf197174c659`.

Issue [#106](https://github.com/bogkom/GhidrAssist/issues/106)
pozostaje OPEN (0 nowych wpisów), #98 osobno.
Nie wznowiono Wyse/Precision, starego Supervisora/timerów,
nie używano prywatnego firmware/projektów ECU411.
**Wszystkie GA-01–GA-18 nadal W ROZWOJU; GA-14 ODŁOŻONE.**
Kolejne: GA-01/02/03/11 — konserwatywne dowody
RESET/VBR/ISR przy nieznanych CALL; GA-06/10/16 —
weryfikowalne wydanie, digest i fizyczna strona
konkretnej kopii PDF; GA-12/15 — trwałość
i kompletność źródeł; GA-17/18 — dalszy CI.

## Obowiązujący checkpoint — 2026-11-06 (GA-01/02/03/11 computed CALL XREF)

**Aktualny chroniony `master`:**
[`da88e9b6ea1ff1d04c34910f19d109c6577c0af8`](https://github.com/bogkom/GhidrAssist/commit/da88e9b6ea1ff1d04c34910f19d109c6577c0af8)
po scaleniu [PR #185](https://github.com/bogkom/GhidrAssist/pull/185).
Poprzednie checkpointy zachowane niżej są historią ukończonych
prac, nie bieżącą listą otwartych PR-ów.

**GA-01/02/03/11 — CZĘŚCIOWO:** W Ghidra 12.1.4
`Instruction.getFlows()` może odzwierciedlać odsyłacz
`RefType.COMPUTED_CALL`, w tym ręcznie dodany przez użytkownika.
Poprzednia analiza mogła zinterpretować jeden taki odsyłacz
na instrukcji `JSR (An)` jako krawędź bezpośredniego CALL,
mimo równoległej flagi niepewności. Dawało to fałszywą
**pozytywną statyczną osiągalność** od RESET oraz pozorne
kandydaty skutków MMIO/SIMCR, VBR i ISR.

Nowa bramka `HardwareDirectCallGate` dopuszcza
do grafu bezpośrednich CALL wyłącznie **zdekodowaną instrukcję
CALL bez cechy `computed`**, z jednym celem przepływu
i dokładnie rozpoznanym wejściem funkcji. Obliczany CALL
pozostaje `UNKNOWN`, widoczny w raporcie
`HardwareInterproceduralMmEffects`, nawet jeśli ma jeden
odsyłacz do prawdziwej funkcji. Istniejące ograniczone,
potwierdzane bajtowo możliwości `MOVEA/JSR (An)`
pozostają **osobnymi kandydatami tylko do odczytu**:
nie tworzą globalnej krawędzi, checkpointu ani uprawnienia
Review/Apply.

**Dokładne dowody:** przetestowany HEAD
`a55f3308de67122aecd0a35120092db1abf18125`
([PR #185](https://github.com/bogkom/GhidrAssist/pull/185))
**62/62 GitHub Actions SUCCESS**, Java21, pełna kompilacja
Ghidry **12.1.4 PUBLIC / Java25** oraz rzeczywista
syntetyczna Ghidra (CPU32 `JSR absolute` kontra
`JSR (A1)` + ręczny `COMPUTED_CALL` XREF, wektor
RESET i tablica kandydatów ISR). Po scaleniu
`da88e9b6ea1ff1d04c34910f19d109c6577c0af8`
**14/14 GitHub Actions SUCCESS**, również pełny build
i rzeczywisty test Ghidry. Drzewo Git HEAD i merge
**identyczne:** `570c9ca51da758066485953102e3aa18ae26080d`.

**Niepotwierdzone:** to nadal tylko analiza statyczna,
nie dowód wykonania CALL/RESET, rzeczywistego zapisu SIMCR,
aktywnego MM, VBR/ISR ani fizycznej mapy CS. Brak
niezależnie uwierzytelnionego wydania/strony PDF i pełnej
analizy pośrednich MAY-ścieżek pozostają lukami.
Issue [#106](https://github.com/bogkom/GhidrAssist/issues/106)
otwarte, bez nowych wpisów; #98 osobna migracja CodeBrowsera.
Nie uruchomiono Wyse/Precision, zatrzymanego Supervisora,
timerów, workerów, prywatnego firmware ani testów AI.

**GA-01–GA-18 nadal W ROZWOJU; GA-14 ODŁOŻONE.**
Dalej: kontrolowana, odrębna prezentacja MAY-skutków
wiarygodnie ograniczonych pośrednich CALL, bez fałszywej
osiągalności RESET/ISR; następnie GA-06/10/16 powiązanie
deklarowanego hash/edycji i stron z konkretną kopią PDF;
GA-12/15 zachowanie niekompletnych dowodów.

## Obowiązujący checkpoint — 2026-11-06 (GA-01/11 RESET exact-entry)

**Aktualny chroniony `master`:**
[`cedc0b8aee8f64a48390bae6dbc9e5be3743a030`](https://github.com/bogkom/GhidrAssist/commit/cedc0b8aee8f64a48390bae6dbc9e5be3743a030)
po scaleniu [PR #183](https://github.com/bogkom/GhidrAssist/pull/183).
Poprzednie checkpointy #180–#182 poniżej pozostają historią,
a nie informacją o otwartych gałęziach.

**GA-01/02/03/11 (CZĘŚCIOWO):** Przed poprawką
`GhidraHardwareFlowService.resetStaticCandidates` traktował funkcję
**zawierającą** adres wektora RESET tak samo jak funkcję, której
**wejście** jest dokładnie równe temu adresowi. Wektor wewnątrz
funkcji mógł wskutek tego błędnie dziedziczyć CALL, STORE/MMIO
i kandydatów VBR/ISR z instrukcji poprzedzających RESET PC.
Obecnie tylko dokładne wejście jest źródłowym korzeniem
ograniczonego grafu CALL; przy PC w środku funkcji wynik
`UNKNOWN RESET ROOT — INTERIOR FUNCTION POINTER`, zbiór
`resetCandidateFunctions` pusty, relacje wektorów
`RESET_ROOT_UNKNOWN` i `resetGraphIncomplete=true`.
Nie modyfikuje to projektu Ghidry ani uprawnień Review/Apply/Undo.

**Dokładne wyniki:** HEAD [PR #183](https://github.com/bogkom/GhidrAssist/pull/183)
`904f478c7749c5c98722bc083e429fd873626aa3`:
**104/104 GitHub Actions SUCCESS**; pełna kompilacja rozszerzenia
**Ghidra 12.1.4 PUBLIC / Java25**, Java21 i rzeczywista
syntetyczna Ghidra headless sprawdzająca CPU32 JSR przed
RESET PC oraz bezpieczną zmianę wektora i cache.
Scalony commit `master`:
`cedc0b8aee8f64a48390bae6dbc9e5be3743a030`,
**15/15 GitHub Actions SUCCESS**, łącznie z pełnym buildem
i realnym testem `reset-interior`. Drzewo Git na HEAD
oraz merge SHA jest **identyczne**:
`a6c4211cde462745c564a3e29acc301e3f78aa79`.

**Rozróżnienie wcześniejszego błędu testu:** stary kandydat
`3fb948f7d553e39d37a2d388c0910f05f1366d76`
miał dwa FAILED w nowym teście GUI/headless przez
porównywanie całych raportów, podczas gdy legalne liczniki
computed/reused GA-12 zmieniają się między przebiegami.
Zmiana testu na asercje trwałych faktów RESET/osiągalności
została wykonana przed ostatecznym 104/104 PASS.
Nie uznawano starego SHA za PASS.

**Ograniczenia:** to nadal analiza **statycznych kandydatów**,
nie dowód wykonania RESET, realnego MM/CS, aktywnego ISR/VBR
czy możliwego przebiegu każdej gałęzi. Dla PC wskazującego
środek funkcji ewentualny faktyczny kod od tego PC wymaga
osobnego, bezpiecznego grafu ograniczonego do poprawnego wejścia.
Issue [#106](https://github.com/bogkom/GhidrAssist/issues/106)
otwarte (0 nowych wpisów produktu), osobno #98. Bez Wyse,
Precision, zatrzymanego Supervisora, prywatnego ECU411 ani
testów AI. **GA-01–GA-18 nadal W ROZWOJU; GA-14 ODŁOŻONE.**
Kolejne priorytety: bezpieczny pośredni CALL/MMIO i niepewność
RESET/VBR/ISR (GA-01/02/03/11), weryfikowane wydania i
SHA-256 dokumentacji (GA-06/10/16), trwałe checkpointy
i kompletność dowodów (GA-12/15), ciągły CI (GA-17/18).

## Obowiązujący checkpoint — 2026-11-06 (aktualizacja po PR #181)

Chroniony `master`:
[`f78478ea837f732bf75e0681599cf36ea16f4bd3`](https://github.com/bogkom/GhidrAssist/commit/f78478ea837f732bf75e0681599cf36ea16f4bd3).
Poprzednie checkpointy zachowane niżej są **historią**, nie listą
otwartych zadań ani bieżącego HEAD.

| Pakiet | Dokładny HEAD PR | GitHub Actions na HEAD | Merge SHA `master` | Actions na merge SHA |
|---|---|---|---|---|
| [#180](https://github.com/bogkom/GhidrAssist/pull/180) — GA-02/03/06: odczytowa klasyfikacja bajtów zapisów CALL względem profilu MCU | `cbd8ab1945bff07cd0aede9a7802497a2a4d0d20` | **58/58 SUCCESS** | `28392aaf0526d37d9656f19a2effd3a35028ee78` | **12/12 SUCCESS** |
| [#181](https://github.com/bogkom/GhidrAssist/pull/181) — GA-06/10/16: właściwe folia MC68332UM D-4/D-5 dla CSBAR/CSOR | `b974b006efc3f39b00b8a9807857f8dae9595746` | **30/30 SUCCESS** | `f78478ea837f732bf75e0681599cf36ea16f4bd3` | **4/4 SUCCESS** |

Dla #180 oraz #181 drzewo Git na przetestowanym PR HEAD
jest **identyczne** z drzewem scalonego commita
(odpowiednio `480498b188547b440627ee9e9d4aa3784d907cd2`
oraz `98a8181f1c8af1e4a35e8fcbc86b2a63f09bb40c`).
Oba pakiety na własnych HEAD przeszły Java21, pełny build
**Ghidry 12.1.4 PUBLIC / Java25** i rzeczywistą syntetyczną
Ghidrę headless; osobne testy `master` potwierdziły ponownie
pełny build na dokładnych merge SHA.

**GA-02/03 — CZĘŚCIOWO.** Dla już pokazanych kandydatów STORE
w kontekście jednego lub dwóch bezpośrednich CALL rozróżniamy
`EXACT_BYTE_RANGE`, `PARTIAL_REGISTER` i
`SPANNING_WHOLE_REGISTER`, łącznie z MM0/MM1 jako
alternatywnymi mapami. Liczba miejsc STORE i ograniczenia dowodów
nie uległy rozszerzeniu. Pełne pokrycie bajtów **nie jest**
dowodem znanej wartości rejestru, aktywnego MM, rzeczywistego
wykonania ani fizycznej mapy CS. Nie uprawnia do Review/Apply.

**GA-06/10/16 — CZĘŚCIOWO.** W oficjalnym MC68332UM, © Motorola
1995, NXP/Freescale-hosted PDF, źródłowa tabela D-2 zawiera
CSBAR0..4 na drukowanej D-4 (fizyczna PDF 218), a CSOR4..10
oraz CSBAR5..10 na drukowanej D-5 (PDF 219). Precyzyjny podział
CSBAR4/CSOR4 potwierdzają testy wszystkich 22 rejestrów.
Odsyłacze w kodzie nadal są **deklaracjami metadanych**:
nie uwierzytelniono żadnej osobno zaimportowanej kopii PDF
ani jej SHA/edycji, nie rozpoznano stanu układu ani wartości reset.

Issue [#106](https://github.com/bogkom/GhidrAssist/issues/106)
pozostaje otwarte bez nowych wpisów produktu;
[#98](https://github.com/bogkom/GhidrAssist/issues/98)
to osobna luka migracji historycznego CodeBrowsera.
Nie wznowiono lokalnych testów Wyse/Precision, timerów,
workerów lub starego Supervisora. Nie zmieniano firmware ECU411,
oryginalnego projektu Ghidry, OAuth ani profili użytkownika.

**GA-01–GA-18: nadal W ROZWOJU; GA-14: ODŁOŻONE.**
Dalsze zależności: GA-01/02/03/11 — ograniczone źródła CALL/RESET;
GA-06/10/16 — weryfikowalna edycja/strona i digest wybranej
kopii PDF; GA-08/12/13/15 — bezpieczne decyzje, checkpointy
i kontrola niepełnych dowodów; GA-17/18 — CI + Automation API v3.

## Obowiązujący checkpoint — 2026-11-06 (GitHub)

**Chroniony `master`:**
[`70a9deeceb029379b21b7be7244051959568f81d`](https://github.com/bogkom/GhidrAssist/commit/70a9deeceb029379b21b7be7244051959568f81d),
po standardowym scaleniu [PR #178](https://github.com/bogkom/GhidrAssist/pull/178).
Poprzednie checkpointy i kandydaci poniżej są **historią**, nie aktualnym
stanem otwartych PR-ów. Nie nadpisywano ich dowodów ani SHA.

| Pakiet | Dokładny HEAD PR | Actions na HEAD PR | Merge SHA `master` | Actions na merge SHA |
|---|---|---|---|---|
| [#177](https://github.com/bogkom/GhidrAssist/pull/177) — GA-02/03: 8/16/32-bit STORE obejmujący bazę śledzonego MMIO, także z zawinięciem MCU24; jeden/dwa CALL | `4afa69aaba9b13c67abcb3c0f1d850be2793848a` | **37/37 SUCCESS** | `a94c11a3f164524c74230dfc09d62cb67ae34070` | **3/3 SUCCESS** |
| [#178](https://github.com/bogkom/GhidrAssist/pull/178) — GA-06/10/16: odrzucanie niewidocznych znaków w deklaracjach fizycznych stron PDF | `e1c725192e8d9e4b00d5a4b1e4cba10b312f7e11` | **28/28 SUCCESS** | `70a9deeceb029379b21b7be7244051959568f81d` | **4/4 SUCCESS** |

W obu przypadkach drzewo Git kandydata i scalonego commita jest
**identyczne** (odpowiednio `0bbb826142f4855395f42ac3888021c32549b7a1`
oraz `d7e6a97926967a1b452d0090273599dc63803da5`).
Na HEAD PR i osobnych SHA `master` przeszły pełne kompilacje
GhidrAssist dla **Ghidry 12.1.4 PUBLIC / Java 25**; na HEAD również
Java 21 oraz istniejące rzeczywiste, izolowane testy syntetycznej
Ghidry headless. Checkpointy szczegółowe zachowano w komentarzach PR.

Od ostatniego checkpointu #170 do obecnego `master` scalono również
[#171](https://github.com/bogkom/GhidrAssist/pull/171) (roadmapa),
[#172](https://github.com/bogkom/GhidrAssist/pull/172) (pośredni JSR,
źródło bajtowe bez promocji CALL),
[#173](https://github.com/bogkom/GhidrAssist/pull/173) (źródłowe
MC68332 SYNCR),
[#174](https://github.com/bogkom/GhidrAssist/pull/174) (ograniczony
NOP/MOVEQ → pośredni JSR),
[#175](https://github.com/bogkom/GhidrAssist/pull/175) (obcy XREF
nie zamyka wyliczanego JSR) i
[#176](https://github.com/bogkom/GhidrAssist/pull/176) (XREF z instrukcji
nie-CALL nie tworzy osiągalności CALL).
Wszystkie są `merged=true`; nie należy ich traktować jako nadal
oczekujących gałęzi produktu.

**Dowody pozostają statyczne / CZĘŚCIOWE:**
GA-02/03 wykazuje tylko potencjalne aliasy zapisów MMIO w wybranych
kontekstach funkcji i CALL — nie wykonany RESET, przyjęty bit MM,
przypisany rozmiar rejestru z samych granic STORE ani fizyczną mapę CS.
GA-06/10/16 weryfikuje składnię **deklaracji** strony, nie stronę
konkretnego wydania manuala czy autentyczność PDF. Nie modyfikowano
oryginalnego firmware ECU411 ani projektu Ghidry. Zachowano
Review/Apply/Undo i ochronę źródeł.

Issue [#106](https://github.com/bogkom/GhidrAssist/issues/106)
otwarte, **0 nowych komentarzy produktu** przy rozpoczęciu tury;
[#98](https://github.com/bogkom/GhidrAssist/issues/98)
pozostaje osobną luką migracji historycznego profilu CodeBrowser.
Nie uruchomiono lokalnych Wyse/Precision, zatrzymanych timerów,
starego Supervisora, sesji workerów ani testów modeli AI.

**GA-01–GA-18 to nadal rozwijane obszary; GA-14 ODŁOŻONE.**
Najbliższe zależności: GA-01/02/03/11 (bounded CALL/RESET, MMIO alias
i formalne granice wiedzy), GA-06/10/16 (wydanie i dokładna strona
manuala), GA-08/12/13 (Review/Apply/Undo, trwałe checkpointy),
GA-15 (kompletność kontekstu/dowodów) oraz GA-17/18 (deterministyczne
Ghidra Actions i zintegrowane Automation API v3).

## Obowiązujący checkpoint — 2026-11-05 (odczyt GitHuba)

Chroniony `master`: `aca665f84144cdd9b057a3968a9d1867f52f701c`,
po scaleniu [PR #170](https://github.com/bogkom/GhidrAssist/pull/170).
**GA-01–GA-18 to 18 nadal rozwijanych obszarów**, nie lista
zaliczonych pojedynczych przypadków; **GA-14 pozostaje ODŁOŻONE**.
Starsze sekcje opisujące „kandydatów”, stan z 4.11 albo
„otwarte PR-y” poniżej zachowano jako **historyczny zapis**,
nie bieżący status tych gałęzi. Wszystkie wyniki odnoszą się do
dokładnych SHA GitHuba, a nie do sesji Wyse/Precision.

| Zmiana | Przetestowany HEAD PR | GitHub Actions na HEAD | Scalone do master |
|---|---|---|---|
| [#168](https://github.com/bogkom/GhidrAssist/pull/168) — prawdziwa CPU32 składnia `D1w*0x1` i `MOVEQ -0x1` w kontekście dwóch CALL | `11df091e886ea0f4a647772b85995b95da249ae2` | **47/47 SUCCESS** | `5e7c3fcbda89ef1e3ba78b53fbfcbf0676885d6b` |
| [#169](https://github.com/bogkom/GhidrAssist/pull/169) — granice indeksowanego przesunięcia 32-bit przed maskowaniem MCU24 | `c58a1579fe7da500490dd141066ebe86eda7b3e7` | **34/34 SUCCESS** | `9e84d8e7208922dd9fb02ca163f000603b20cdf1` |
| [#170](https://github.com/bogkom/GhidrAssist/pull/170) — real CPU32 `D1.W*2`, sign extension, zawijanie 24-bit po dwóch JSR | `6a5973f08566eec837484c7b7df5a17acba88e3b` | **23/23 SUCCESS** | `aca665f84144cdd9b057a3968a9d1867f52f701c` |

Po scaleniu: na osobnych SHA `master` #168 **12/12 SUCCESS**,
#169 **4/4 SUCCESS** i #170 **2/2 SUCCESS** (w każdym pełna
kompilacja rozszerzenia Ghidry 12.1.4 PUBLIC/Java25; liczby dotyczą
jedynie uruchomionych workflow danego merge SHA).
PR-y zawierają trwałe checkpointy wyników i ograniczeń;
nie należy zastępować ich pojedynczym syntetycznym PASS.

**GA-02/03 (CZĘŚCIOWO):** statyczny indeksowany adres MCU24
i przekazanie A0/D0/D1 przez dokładnie dwa bezpośrednie JSR
przetestowano na rzeczywistej izolowanej Ghidrze. Niedostępny
D1 to nieznany alias; adresy SIMCR/CSBAR pozostają tylko
możliwymi źródłami STORE. Nie dowiedziono wykonanego RESET,
write-once MM, aktywnego VBR/ISR, pośrednich celów CALL ani
fizycznej mapy CS. Trwałe Review/Apply/Undo pozostaje
odrębną, zatwierdzaną ścieżką.

**GA-17/18 (CZĘŚCIOWO):** wyznacznikiem są regresje Java21,
pełny build Ghidry 12.1.4 PUBLIC/Java25 oraz rzeczywista
syntetyczna Ghidra headless/CI; Automation API v3 pozostaje
zintegrowanym torem produktu. Historyczne testy
Wyse/Precision/legacy Supervisor pozostają zatrzymane.
Issue [#106](https://github.com/bogkom/GhidrAssist/issues/106)
otwarte, bez nowych komentarzy produktu. Issue #98
utrzymuje osobną lukę migracji starego CodeBrowsera.

**Następne kryteria:** GA-01/02/03/11 — większe, bezpiecznie
ograniczone statyczne ścieżki i pośrednie aliasy MMIO,
wciąż bez twierdzeń o runtime. GA-06/10/16 —
wydanie/strona dokumentacji sprzętowej. GA-08/12/13 —
bezpieczna edycja i trwałość decyzji. GA-15 —
długie przebiegi i kompletność dowodów. GA-17/18 —
dalsze regresje w Actions i przez Automation API.

## GA-01/11 — kandydat 2026-11-05: niepewność RESET w korelacji wektorów

W `HardwareVectorResetCorrelation` istniejące `flowUncertain` musi
uwzględniać również brak rozpoznanego korzenia RESET lub niekompletny
graf połączeń, nawet gdy lokalne poddrzewo wektora jest domknięte.
Zachowujemy adresy, relacje statyczne i niezależne kandydaty STORE/VBR.
Java21 i pełny build Ghidry 12.1.4 PUBLIC / Java25 wymagają PASS na
dokładnym SHA. Nie jest to dowód wykonania RESET/ISR.

## GA-01 — kandydat 2026-11-05: kolejka RESET i cykle CALL

Statyczny graf wywołań RESET ma odrzucać eksplozję powtórzonych ścieżek:
kolejka BFS harmonogramuje każdy bezpośredni cel tylko raz i pozostaje
ograniczona liczbą węzłów. Wykrywanie cykli jest niezależne od drzewa
najkrótszych ścieżek (Kahn); zbieżność ani zdublowana krawędź nie oznacza
rekurencji. Przekroczenie rozmiaru grafu lub kolejki oznacza
`TRUNCATED/UNKNOWN`, nie dowód braku SIMCR/VBR. Java21 i pełny build
Ghidry 12.1.4 PUBLIC / Java25 wymagają osobnego PASS na SHA PR.
Nie oznacza to wykonania RESET ani aktywnych przerwań.

## GA-12 — kandydat 2026-11-05: tożsamość właściciela epoki CFG

Odczytowe generacje unieważniania checkpointów mają być izolowane na
**konkretny obiekt Ghidra Program**, nie przez `equals()` współdzielony
przez dwa odrębne obiekty. `WeakHashMap` zastąpiono słabymi kluczami
identyczności z `ReferenceQueue`. Java21 testuje kolidujące `equals`,
niezależne unieważnienia oraz niezarejestrowanego właściciela. Czas życia
programu i wersja analizy nadal są weryfikowane osobno. CI i pełny
build Ghidry 12.1.4 wymagają odrębnego PASS na SHA PR. Nie oznacza
to wznowienia obliczeń między różnymi Program/JVM.

## GA-06 — kandydat 2026-11-05: źródła HTTPS w manifestach

Ograniczenie strukturalnego podglądu zewnętrznych profilów: zewnętrzny
`DOCUMENT` wymaga jednoznacznego URI HTTPS z hostem, bez userinfo,
Unicode bidi/niewidocznych znaków i osadzonych CR. Standardowy CRLF,
ścieżki kodowane procentowo i zapytania są zachowane. Nie jest to
weryfikacja źródła PDF ani wydania i nie wykonuje importu. Wymagane
Java21 regresje parsera i pełny build Ghidry 12.1.4 na własnym SHA.

## GA-02/03 — kandydat 2026-11-05: wspólny budżet CALL i memoizacja

Nowa, niezależna gałąź po scalonym #148: memoizacja odczytowych podsumowań
konkretnego celu CALL w obrębie jednego przebiegu oraz wspólny limit
**16 384 zaplanowanych adresów** obejmujący także nieznane cele. Wyniki
po wyczerpaniu budżetu pozostają jawnie `LIMITED/UNKNOWN`; nie są
negatywnym dowodem braku SIMCR/MM ani zgodą Review/Apply. Przewidziane
regresje Java21: współdzielone cele, dwa duże grafy z nieznanymi
krawędziami, utrata budżetu przed znanym MM, porządek deterministyczny,
niepoprawni callerzy. Wymagany odrębny PASS CI i pełna kompilacja
Ghidry 12.1.4 PUBLIC / Java25 na dokładnym SHA. Bez testów lokalnych
Wyse/Precision i zatrzymanego Supervisora.

## GA-13 — aktualizacja 2026-11-04 po scaleniu PR #146

Chroniony `master` po [PR #146](https://github.com/bogkom/GhidrAssist/pull/146):
`ab0c61afac00e164c9b5ce2916444e3c297c451b`.
Dokładny HEAD pakietu:
`873eccb278f635c7882617574a3bc3625bc9ff6d`,
**22/22 GitHub Actions SUCCESS**, w tym Ghidra 12.1.4 PUBLIC / Java25
z prawdziwym syntetycznym `FunctionManager`, transakcyjnym
GhidrAssist Apply/Undo/Redo i testem Java 21. Identyczne drzewa Git
przed i po scaleniu:
`687c1122c84480b03029b155c5e218e31378520d`.
Na osobnym SHA scalonego `master` zakończyły się
**3/3 GitHub Actions SUCCESS**, w tym pełna kompilacja rozszerzenia,
GA-12 rewizje i źródłowy test GA-13.

Dla GA-13 zaimplementowano w Program Options **wersjonowaną
informację o zatwierdzonej przez GUI operacji zmiany nazwy funkcji**,
zapisując ją w tej samej transakcji co `setName`; Undo/Redo
przywraca zarówno nazwę, jak i rekord. To **częściowe**
pochodzenie operacji, nie ustalenie autorstwa ani audyt wszystkich
edycji Ghidry, a hash jest kontrolą integralności, nie podpisem.

**Nowy kandydat testowy:** weryfikacja trwałości rzeczywistych
danych Program po **zapisie i niezależnym uruchomieniu Ghidry w
drugim JVM**, na tej samej syntetycznej bazie. Jeden przebieg
tworzy i zapisuje zatwierdzoną nazwę z rekordem, drugi bez
ponownego importu odczytuje Function/Options i sprawdza
brak skutków ubocznych odczytu. Testy `ga13-receipt-restart-headless`
wymagają własnego PASS na dokładnym SHA; nie traktować starego
Undo/Redo PASS jako dowodu trwałości po restarcie.

Issue #106 pozostaje otwarte bez komentarzy wymagających poprawy;
#98 jest osobną migracją CodeBrowser. Bez Wyse/Precision/legacy
Supervisor; wyłącznie syntetyczne dane Ghidry na Actions.
GA-01–GA-18 nadal rozwijane; GA-14 odłożone.

## Aktualny stan — 2026-11-04, scalony PR #145 i rozwój GA-13

GitHub `master` po właścicielsko zatwierdzonym [PR #145](https://github.com/bogkom/GhidrAssist/pull/145):
[`d77f679977645961673c7727074df105c027cd49`](https://github.com/bogkom/GhidrAssist/commit/d77f679977645961673c7727074df105c027cd49),
drzewo `07ae919f359abf3c928f7bc4db94e87875143ba1`
**identyczne** z przetestowanym PR HEAD
`9e1eec99d28919f8da2b9f3abafc6b901c2cb2de`.
Na HEAD **21/21 GitHub Actions SUCCESS**, w tym Java21, pełna
kompilacja Ghidry 12.1.4 PUBLIC / Java25 i rzeczywista syntetyczna
Ghidra headless; **na dokładnym scalonym master 2/2 GitHub Actions
SUCCESS**, osobno Java21 nazw/CSV i pełny build.

**Priorytet następny GA-13:** oparta na istniejącym `Review names…`
trwała, wersjonowana informacja o **konkretnej operacji nazwania
funkcji**, przechowywana w Ghidra Program Options i zapisywana
**w tej samej transakcji** co zaakceptowane `setName`.
Zawiera Function entry, przed/po, źródłowy import SHA (nie SHA
nowszego programu), rewizję przeglądu, statyczną rolę, zebrane
rejestry i licznik unikalnych miejsc zapisu. Odporny na niepełne
pola i zmianę formatu odczyt ma umożliwiać powiązanie Undo/Redo
z usunięciem/przywróceniem rekordu. Wpis przypisuje operację
GhidrAssist, **NIE** potwierdza autora ludzkiego/AI; hash jest
kontrolą spójności, nie uwierzytelnieniem.

Wymagane testy: Java21 deterministyczny codec i limit pól;
rzeczywista izolowana Ghidra 12.1.4 PUBLIC z dwufunkcyjnym
Apply, rollback, Undo, Redo i ponownym Undo; pełna kompilacja
rozszerzenia na **dokładnym nowym SHA**. Ten pakiet pozostaje
kandydatem do czasu weryfikacji CI. Nie rozszerza Review/Apply
uprawnień ani nie twierdzi o wykonaniu ECU411.

Issue #106 nadal otwarte (zero nowych komentarzy); Issue #98
osobna luka migracji starego CodeBrowser. Wszystkie GA-01–GA-18
pozostają rozwojowe, GA-14 odłożone. Wyse/Precision/legacy
Supervisor nie uruchomiono.

## GA-02/03 oraz GA-08/13 — 2026-11-04, po scaleniu PR #144

Na wyraźnej wcześniejszej zgodzie właściciela na bezpieczne scalanie
przetestowanych pakietów zamknięto
[PR #144](https://github.com/bogkom/GhidrAssist/pull/144)
z `merged=true`. Chroniony `master`:
[`30b1a9146b19939d884200648d545fb45797620c`](https://github.com/bogkom/GhidrAssist/commit/30b1a9146b19939d884200648d545fb45797620c).
Dokładny, przetestowany PR HEAD:
`406d4464efaf3ccf3ef55064b4244c46909ffe67`;
**20/20 GitHub Actions SUCCESS** (Java21, Ghidra
12.1.4 PUBLIC / Java25 i rzeczywista syntetyczna Ghidra headless).
Drzewa Git PR HEAD / merge są identyczne:
`cb7b23d97a20f46c4167847be0daf3d8979b37ac`.
Po scaleniu osobna pełna kompilacja na dokładnym merge SHA
**1/1 GitHub Actions SUCCESS** ([41885764324](https://github.com/bogkom/GhidrAssist/actions/runs/41885764324)).
GA-02/03 pozostają **CZĘŚCIOWO**: kolejka transytywnego grafu CALL
jest teraz limitowana również liczbą zaplanowanych i nierozpoznanych
węzłów; głęboka detekcja cykli nie przepełnia stosu Javy.
Wynik `LIMITED/UNKNOWN` nie wyklucza późniejszego STORE SIMCR/MM.

**Nowy, niezależny pakiet GA-08/13:** zabezpieczenie trzeciego
(starszego) eksportu CSV z podpowiedziami **ról wskaźników** przez
wspólny encoder komórek Review (limit 512 znaków, maskowanie
formuł/Unicode) oraz osobny limit 5000 wierszy z licznikiem
`OMITTED_ROWS` i znacznikiem `INCOMPLETE_EXPORT_NEVER_AUTO_APPLY`.
Nie tworzy automatycznych nazw, zatwierdzeń, rzeczywistej historii
autorów ani trwałego dziennika Undo; wymaga własnych nowych
regresji Java21/Ghidra 12.1.4 i **PASS na dokładnym SHA** przed
scaleniem.

Issue #106 nadal otwarte bez nowych problemów; Issue #98 pozostaje
osobną luką migracji starego CodeBrowser. Wszystkie 18 obszarów
nadal rozwojowe, GA-14 odłożone. Nie uruchomiono zatrzymanych
testów Wyse/Precision, timerów, sesji ani Supervisora.

## Aktualizacja GA-02/03 — 2026-11-04, po scaleniu #142 i #143

**Źródło stanu: GitHub.** Właściciel wcześniej zatwierdził scalanie
przetestowanych pakietów. [PR #142](https://github.com/bogkom/GhidrAssist/pull/142)
dotyczący ograniczonych wejść one-hop/two-hop został scalony do chronionego
`master` jako `98be5608eac121e1dcd141fb6db651724e5172ef`.
Zachowano identyczne drzewo Git PR i merge SHA
`394e47d945524bfb5291b677333d6e388bf05cf8`.
Dokładny PR HEAD: `e3384ed94940c781ac788feb5e04fe773d9cb89e`,
**21/21 GitHub Actions SUCCESS**, w tym Java21, pełny build
Ghidry 12.1.4 PUBLIC / Java25 i syntetyczna Ghidra headless.
Na dokładnym merge SHA: osobny **1/1 CI SUCCESS** (pełny build).

[PR #143](https://github.com/bogkom/GhidrAssist/pull/143)
zabezpiecza starsze eksporty CSV propozycji nazw rejestrów/funkcji
przed formułami ukrytymi znakami Unicode. Przeszedł **21/21 GitHub
Actions SUCCESS** na dokładnym HEAD
`935fa6b9efc6e6dc8470f10d06f0533512ae95b9` i został scalony
jako `4664e4d3e3a33ccf9b52c24a89d5a42533d6066d`.
Drugi merge dodaje tylko sześć plików PR #143 do #142; kontrola
blobów potwierdziła brak nadpisania plików źródłowych obu pakietów.
Po scaleniu końcowy SHA uzyskał oddzielny **2/2 CI SUCCESS**
(pełny build + Java21 nazwy/CSV). Te kontrole nie dowodzą
ruchu na ECU411 ani prawdziwego autorstwa zmian.

**Bieżący następny pakiet GA-02/03:** rozwiązać ryzyko nieograniczonej
kolejki transytywnego CALL w `HardwareInterproceduralMmEffects` przez
deduplikację i `maxCount` także dla zaplanowanych/nieznanych adresów,
oraz zastąpić rekurencyjne wykrywanie cykli iteracyjnym DFS.
Przekroczenie budżetu pozostaje jawnie **LIMITED/UNKNOWN**, bez
fałszywego wniosku o braku zapisów SIMCR/MM. Deterministyczne testy
Java21 mają obejmować szeroki graf, głęboki ciąg krawędzi, prawdziwy
cykl, wielokrotne wspólne cele oraz nieznane węzły.
**Przyszłego CI PASS nie wolno zakładać przed wynikiem na dokładnym SHA.**

Issue #106 pozostaje otwarte bez nowych wpisów. PR #98 zachowuje
oddzielną lukę migracji profilu CodeBrowser. GA-01–GA-18 nadal
nieukończone; GA-14 odłożone. Testy lokalne Wyse/Precision i
stary Supervisor pozostają zatrzymane.

## Kontynuacja GA-02/03 — 2026-11-04, po scaleniu #141

Chroniony `master` po właścicielsko zatwierdzonym PR #140 i
niewielkim, przetestowanym PR #141: merge SHA
[`703693c52fee4e300e2a896dba4b475262672459`](https://github.com/bogkom/GhidrAssist/commit/703693c52fee4e300e2a896dba4b475262672459).
PR #141 zachował zgodne drzewo źródeł i uzyskał **25/25 GitHub
Actions SUCCESS** na dokładnym HEAD oraz **1/1 SUCCESS** (pełna
kompilacja Ghidry) po scaleniu na dokładnym merge SHA.
Zależne #133–#139 zostały zamknięte administracyjnie po sprawdzeniu,
że ich commity są przodkami `master`. Historia i dowody nie zostały
nadpisane, nie wykonywano drugiego scalania.

Nowy pakiet GA-02/03 na osobnej gałęzi dodaje walidację wejścia
dla `one-hop` / `two-hop`: maksymalnie 4096 źródłowych adresów
rejestrów MC68332, brak `null` i adresów spoza przestrzeni 24-bit;
dodatkowo w `one-hop` maksymalnie 96 opisów callee. To ochrona
odporności i kompletności **kontekstu źródłowego**, a nie nowe
twierdzenie o wykonaniu CALL, rzeczywistym SIMCR/MM, VBR czy
fizycznym CS. Regresje obejmują progi i izolację wyników; **PASS
dla nowego SHA należy potwierdzić osobno**, nie na podstawie master.

Zależności dalej rozwojowe: wielopoziomowy GA-02/03, trwałe
Review/Apply/Undo i pochodzenie decyzji GA-08/13 oraz PDF
GA-06/10/16. GA-14 nadal odłożone, Issue #106 otwarte bez nowych
problemów; Wyse/Precision/legacy Supervisor pozostają zatrzymane.

## Aktualizacja master — 2026-11-04, po zatwierdzonym scaleniu PR #140

Na wyraźne polecenie właściciela [PR #140](https://github.com/bogkom/GhidrAssist/pull/140)
został scalony standardowym merge do chronionego `master`.
Commit scalający: [`73363ccd881efb976b0690857acb6157398b20d2`](https://github.com/bogkom/GhidrAssist/commit/73363ccd881efb976b0690857acb6157398b20d2).
Dokładny HEAD kandydata:
[`eccdc7ac7743533c2df7a6f477fe33367f247572`](https://github.com/bogkom/GhidrAssist/commit/eccdc7ac7743533c2df7a6f477fe33367f247572).

- **55/55 GitHub Actions SUCCESS** na kandydata SHA, w tym Ghidra
  **12.1.4 PUBLIC / Java 25**, Java 21, rzeczywista syntetyczna
  Ghidra headless z CALL/VBR/ISR i trwałym checkpointem oraz
  deterministyczne testy bezpieczeństwa.
- **Identyczne drzewa Git** na kandydacie i commicie scalającym:
  `4b7f55449acf6de0552532d91bed6e71522319d9`.
  Odrębne workflow `master` na **dokładnym merge SHA**:
  **11/11 GitHub Actions SUCCESS**, w tym pełna kompilacja rozszerzenia.
- Historia oryginalnych PR-ów **#133–#139** została zachowana w
  dwurodzicowych commitach integracyjnych. #135 obejmuje GA-02/03
  jednopoziomowy CALL i GA-11 MOVEC/VBR; #136 dwa poziomy CALL;
  #137 podpis checkpointu rozróżniający `null` i `-1`;
  #138 eksport CSV odporny na niewidoczne prefiksy Unicode;
  #139 właściwe pochodzenie tabel VBR zamiast etykiety image-zero.
  W testowym pliku Ghidry zachowano obie regresje CALL/VBR.
- **Wszystkie 18 obszarów pozostają rozwojowe** według kryteriów z tabeli
  poniżej; to rozszerzenie bazy GA-02/03/11/12/13, a **nie** dowód
  wykonania kodu na ECU411, aktywnego MM/VBR, fizycznego dekodowania CS
  ani ukończenia GA-01–GA-18. GA-14 wciąż odłożone.
- Issue #106 nadal otwarte (brak nowych zgłoszeń); Issue #98 to
  niezależna luka migracji starego profilu CodeBrowser. Nie wznowiono
  lokalnych testów Wyse/Precision, zatrzymanych workerów, timerów
  ani Codex Supervisora. Testy kolejnych zmian pozostają CI-first.

Punkt kolejnej kontynuacji: pogłębianie GA-02/03 statycznych przepływów
pośrednich rejestrów, bezpieczne checkpointy GA-12 oraz pochodzenie
Review/Apply/Undo GA-08/13; dokumentacja profilowa GA-06/10/16 z
wydaniem i stroną PDF.

## Historyczny stan — 2026-11-04, po kontrolowanym scaleniu PR #131

**GitHub = źródło prawdy.** [PR #131](https://github.com/bogkom/GhidrAssist/pull/131)
został scalony standardowym merge przez chroniony `master`,
z zachowaniem oryginalnej historii 13 PR-ów #118–#130.

- **Commit wdrożenia:** [`217a5dd43e48135cde930e6f14dcb9b879c12b23`](https://github.com/bogkom/GhidrAssist/commit/217a5dd43e48135cde930e6f14dcb9b879c12b23).
- **Dokładny HEAD kandydata:** `e182c0f2b1f49e13b1975727956d1dcc2347d32e`.
  **55/55 GitHub Actions SUCCESS**, w tym Java 21, kompilacja rozszerzenia
  Ghidra 12.1.4 PUBLIC / Java 25, rzeczywista syntetyczna Ghidra headless,
  Xvfb/CodeBrowser oraz Automation API na izolowanym projekcie.
- **Identyczne drzewa obu commitów:** `4279c8fbead2921d3d5814d635eef63f8908782b`.
  Zatem komplet zweryfikowanych plików jest dokładnie taki sam na
  scalonym SHA, bez odchyleń w konflikcie po stronie `master`.
  Na **dokładnym merge SHA** dodatkowo **22/22 push GitHub Actions SUCCESS**,
  w tym [pełna kompilacja Ghidry 12.1.4](https://github.com/bogkom/GhidrAssist/actions/runs/41834860451).
- [RESET / wektory / źródła ISR](https://github.com/bogkom/GhidrAssist/actions/runs/41833621753),
  [Review/Apply nazw + Undo / odrzucenie starej rewizji](https://github.com/bogkom/GhidrAssist/actions/runs/41833621858),
  [CALL → checkpoint i unieważnianie cache](https://github.com/bogkom/GhidrAssist/actions/runs/41833621715),
  [trzy JVM, częściowy fixed point CFG](https://github.com/bogkom/GhidrAssist/actions/runs/41833621809),
  [Automation API](https://github.com/bogkom/GhidrAssist/actions/runs/41833621839) i
  [rzeczywisty syntetyczny CodeBrowser pod Xvfb](https://github.com/bogkom/GhidrAssist/actions/runs/41833621737):
  **CI PASS** na HEAD kandydata — nie oznacza testu na oryginalnym firmware.
- GitHub oznaczył bezpośrednie PR-y #118, #119, #120, #121, #122,
  #124 jako `Merged`. Zależne PR-y #123, #125–#130 są **administracyjnie
  zamknięte**, ponieważ każdy ich HEAD jest już przodkiem `master`
  (GitHub compare: 0 commitów behind). Odrębne etykiety `Closed`
  w interfejsie nie oznaczają braku włączenia kodu.
  Ich oryginalne SHA, komentowane checkpointy i dowody CI pozostają.
- Starsze, historyczne PR-y spoza tego pakietu nie są automatycznie
  uznane za wykonane ani zamykane; Issue #106 nadal jest otwartą
  skrzynką problemów produktu, bez nowych komentarzy. Issue #98
  nadal wymaga odrębnego dowodu migracji starego profilu CodeBrowser.

**Statusy obszarów po integracji** (18 obszarów, nie 18 jednorazowych
testów; `BAZA_WDROŻONA` oznacza ograniczoną bazę, nie zakończenie):

| Obszar | Stan | Nowa potwierdzona baza w `master` | Kryteria nadal otwarte |
|---|---|---|---|
| **GA-01** RESET | CZĘŚCIOWO | Statyczna korelacja RESET z wektorami, ograniczony graf wywołań i warunki spójności | Niepełne skoki, analiza międzyfunkcyjna, brak śladu wykonania MCU |
| **GA-02** SIMCR/MM | CZĘŚCIOWO | Możliwe MMIO STORE, nakładanie bajtów SIMCR, 24-bitowe adresy, bounded CALL i stałe po RTS; **w nowym PR**: odrębne konteksty argumentów A/D dla jednego bezpośredniego CALL; **w zależnym PR**: bezpieczny, nieutrwalany łańcuch `CALL → bridge → CALL → MMIO` | Warunki pierwszego wykonanego zapisu / write-once, bardziej złożone wielopoziomowe ścieżki, brak dowodu aktywnego MM |
| **GA-03** pośrednie MMIO | CZĘŚCIOWO | CFG/P-code, indeksowanie, aliasy, bezpieczne unknown STORE, CALL-BARRIER i zgodność ścieżek; **w nowym PR**: potencjalne MMIO według argumentów ustalonych na konkretnym CALL PC (nie globalny Apply); **w zależnym PR**: jedno pośrednie CALL, rozbieżne gałęzie fail-closed i usunięcie A7 na obu granicach wywołania | Dalsze międzyfunkcyjne ścieżki, pośrednie CALL, niepełne dynamiczne aliasy |
| **GA-04** CSBOOT/CS | BAZA_WDROŻONA | Statyczna warunkowa tabela 12 okien z pochodzeniem źródłowym | Więcej konfliktów i wariantów CSPAR/CSOR; brak fizycznej mapy |
| **GA-05** Review/Apply/Undo | BAZA_WDROŻONA | Jawny preflight, bezpieczne zatwierdzanie, transakcje, Ghidra Undo, blokady niepewności | Rozszerzone scenariusze decyzji i uprawnień, bez automatycznego Apply |
| **GA-06** profile MCU | CZĘŚCIOWO | MC68332 wybierany jawnie, manifesty i sprawdzanie fizycznych stron PDF fail-closed | Zweryfikowane kolejne MCU i wydania dokumentacji z dowodami |
| **GA-07** analiza/raport/RAG | BAZA_WDROŻONA | Wersjonowany komplet źródeł, raport statyczny i eksport | Długie scenariusze i dalsza spójność wyników |
| **GA-08** nazwy | CZĘŚCIOWO | Propozycje funkcji, blokada nieaktualnej rewizji Apply, transakcja i Undo | Zmienne lokalne, argumenty i wskaźniki z Review/Undo |
| **GA-09** MMIO Explorer | BAZA_WDROŻONA | Read-only Listing i GUI CodeBrowser na syntetycznej Ghidrze w Actions | Dalsze przypadki GUI i rzeczywista migracja starego profilu (#98) |
| **GA-10** bitfieldy | CZĘŚCIOWO | Wybrane pola MC68332, konsekwentny dowód fizycznej strony i wydania | Pozostałe rejestry i ścisła walidacja pełnego korpusu |
| **GA-11** IRQ/VBR | CZĘŚCIOWO | Źródłowa korelacja wektor–RESET–funkcja i kandydaty ISR; **w PR**: ograniczony odczyt relokowanych tablic źródłowych wskazywanych przez MOVEC-to-VBR (zob. `docs/hardware-relocated-vbr-source-candidates.md`) | Dalsze pośrednie ISR, warunkowa relokacja i brak dowodu aktywnego IRQ |
| **GA-12** analiza przyrostowa | CZĘŚCIOWO | Ukończony CFG w RAM/dysku, per-function restart oraz bounded mid-function worklist przez JVM; SHA pełnego Program/JAR i CALL returns | Trwałość szerszych sesji i decyzji, więcej przerwań i wersjonowania |
| **GA-13** pochodzenie zmian | CZĘŚCIOWO | Rewizja zatwierdzonego Rename, SourceType, rollback/Undo | Trwała historia decyzji, autorów i powiązań zmian |
| **GA-14** firmware diff | ODŁOŻONE | Brak odrębnego porównania firmware | Schemat dowodów, Ghidra Version Tracking i izolowane porównanie |
| **GA-15** Agentic | CZĘŚCIOWO | Niepełne źródła pozostają oznaczone po pruningu findings-cache | Kontrola długich przebiegów, kontekstu i wznowień |
| **GA-16** PDF/RAG | CZĘŚCIOWO | Fail-closed fizyczne strony, wydanie i identyfikowalny dokument | Bardziej kompletne źródłowe korelacje rejestrów z PDF |
| **GA-17** testy/CI | CZĘŚCIOWO | 55/55 PR CI, 22/22 master push CI, realna syntetyczna Ghidra/Xvfb, JSON/JUnit/SHA | Dalsze scenariusze regresyjne, stary profil CodeBrowser #98 |
| **GA-18** automatyzacja | TOR_ZMIENIONY | Automation API v3 + agent CLI, kontrolowane GitHub Actions, CI-first integracja | Pełna autonomiczna orkiestracja i pomiar limitów wymagają osobnej decyzji |

**Niezmienne ograniczenia bezpieczeństwa:** statyczne P-code/Listing/CFG
nie dowodzą faktycznego wykonania RESET, zatrzaśnięcia MM, aktywnego
VBR/ISR ani rzeczywistej mapy magistrali. Generic CPU32 nie dostaje
automatycznie definicji MC68332; Profile/Review/Apply/Undo pozostają
kontrolowane. Dane oryginalnego ECU411, projekt Ghidry, profile i OAuth
nie były dotykane. Historyczne GUI/CUA/headless na Wyse/Precision oraz
worker, Goal i timery Supervisora **pozostają zatrzymane**.

**Następna praca**: konserwatywna analiza GA-02/03/11 przepływów
międzyfunkcyjnych i VBR/ISR; GA-06/10/16 zweryfikowane profile i
bitfieldy z wydaniem/stroną; GA-08/12/13 historia decyzji z Undo oraz
systematyczne pokrycie funkcjonalności przez GitHub Actions.
Nie traktować żadnego GA-01–GA-18 jako zamkniętego tylko dlatego, że
podstawowa funkcjonalność działa.

## Historyczny plan kompozycji — 2026-11-04 (przed scaleniem do `master`)

Kandydat `integration/ga01-ga18-reviewed-20261104` zachowuje oryginalną
historię i źródłowe dowody CI **wszystkich 13 zależnych/niezależnych
PR-ów #118–#130**, bez powielania ukończonych testów.
Punkt wyjścia: chroniony `master` `fda73ad65ff38c1c8030847a74e02a9d56d0afae`.

- Najpierw połączono statyczną analizę MCU `#122 → #123 → #126 → #128`
  z trwałym cache `#124 → #125 → #127 → #129` w PR #130.
  Wersja sygnatury funkcji `GA12-FUNCTION-CFG-FIXPOINT-2`
  obejmuje posortowane `verifiedCallReturns`; zmiana dowodu
  zwracanego rejestru unieważnia zarówno zapisane wyniki, jak i
  niedokończony stan CFG. Dokładny SHA PR #130:
  `21f250507e33c8452830e9438f8170ae954d2e12`;
  38/38 GitHub Actions SUCCESS.
- Następnie na osobnej gałęzi włączono PR **#118** z zależnościami
  RESET → wektory/ISR do wspólnego `GhidraHardwareFlowService`;
  `GhidraInterruptVectorService` dostaje rzeczywisty statyczny
  zbiór osiągalnych kandydatów, nie fałszywy ślad wykonania.
- Pakiety **#119** (zweryfikowane strony PDF, profile, bitfieldy)
  i **#120** (niekompletne źródła wyników Agentic) zachowują swój
  pierwotny zakres i historii SHA bez niepotrzebnych zmian.
- **#121** wymaga zarówno kontroli rewizji `HardwareAnalysisRevision`
  w `Review → Apply`, jak i regresji w tym samym testowym
  `Ga11VectorHeadlessMain`. Zachowano gałęzie `branch-cache`,
  `leaf-return`, `branch-leaf`, `function-stage-resume`
  oraz negatywną asercję `rename_stale_revision_blocked`.

**Brama do `master`:** najpierw otwarty PR integracyjny, następnie
kompilacja rozszerzenia dla Ghidry **12.1.4 PUBLIC / Java 25**,
regresje Java 21, rzeczywista syntetyczna Ghidra headless oraz
istniejące testy Xvfb/CodeBrowser/Automation API na dokładnym
commicie kompozycyjnym. GitHub Actions może wymagać ponowienia
**tylko infrastrukturalnie zablokowanego zadania** (np. Maven HTTP 429),
nigdy przenoszenia PASS z innego SHA. Dopiero po pozytywnych
wymaganych kontrolach i zgodnie z ochroną gałęzi możliwe jest
scalenie zatwierdzonego PR-a.

To nadal **częściowy zakres 18 obszarów**; zwłaszcza analiza RESET,
SIMCR/MM, CS, VBR/ISR i cache daje dowody statyczne, nie
potwierdza wykonania MCU ani fizycznej konfiguracji magistrali.
Issue #106 pozostaje skrzynką problemów produktu; Issue #98
zachowuje osobną lukę migracji starego profilu CodeBrowser.
Przerwane testy i workery Wyse/Precision/Codex Supervisora nie
są uruchamiane.

## Historyczna migawka PR-ów — 2026-11-04 (przed scaleniem #131)

**Stan przed scaleniem #131:** ówczesny `master` na
`fda73ad65ff38c1c8030847a74e02a9d56d0afae`.
Poniższe CI dotyczy **dokładnych commitów gałęzi PR**, nie `master`,
formalnej akceptacji Supervisora ani pełnego zamknięcia GA-01–GA-18.
Wszystkie obszary pozostają CZĘŚCIOWO lub ODŁOŻONE zgodnie z tabelą niżej.

| Pakiet | PR | CI PASS / wszystkie workflow na HEAD | Etap review |
|---|---|---:|---|
| RESET / wektory / ścieżki | #118 | 26/26 | osobny, nakłada się na `GhidraHardwareFlowService` |
| PDF / MCU / bitfieldy | #119 | 13/13 | niezależny |
| Agentic / kompletność źródeł | #120 | 2/2 | niezależny; pełna kompilacja w CI |
| Bezpieczne nazwy względem rewizji | #121 | 24/24 | wymaga dostosowania harnessu przy wspólnej integracji |
| SIMCR overlapping + modulo 24 bit | #122 | 24/24 | fundament GA-02/03 |
| Statyczne skutki CALL (unknown alias) | #123 | 24/24 | po #122 |
| Trwały ukończony etap CFG | #124 | 14/14 | fundament GA-12 |
| Ukończone funkcje w RAM | #125 | 26/26 | po #124 |
| Bezwarunkowe wartości po RTS | #126 | 27/27 | po #123 |
| Trwałe ukończone funkcje po restarcie | #127 | 29/29 | po #125 |
| Wszystkie ścieżki acyklicznego RTS | #128 | 28/28 | po #126 |
| Trwała niedokończona kolejka CFG | #129 | 28/28 | po #127 |

**Zależności:** GA-02/03: `#122 → #123 → #126 → #128`;
GA-12: `#124 → #125 → #127 → #129`. PR **#130** jest
odizolowanym punktem połączenia *obu historii Git*, z nowym SHA-256
`HardwareFunctionStageCache.signature` w schemacie `-2`, który
uwzględnia posortowane `verifiedCallReturns` i odrzuca stare
checkpointy po zmianie podsumowania funkcji wywoływanej.
Pełna integracja wymaga **własnego CI na finalnym SHA**.

**Ważne niekompatybilności do review:** #118 rozszerza wywołanie
`GhidraInterruptVectorService.analyze` i musi zostać zgodnie złączony
z interproceduralnym `GhidraHardwareFlowService`; #121 wymaga
`HardwareAnalysisRevision` przy Apply nazw i modyfikuje ten sam
syntetyczny harness `Ga11VectorHeadlessMain`. Nie wolno pomijać tych
zmian przez proste zastąpienie pliku.

**Tryb testowania:** tylko GitHub Actions na Ghidrze 12.1.4 PUBLIC
i Javie 21/25. Historyczne timery, GUI/CUA/headless na Wyse/Precision
i natywny Supervisor są zatrzymane decyzją właściciela. PR #98
zachowuje osobny brak testu migracji starego CodeBrowsera;
Issue #106 pozostaje otwartą skrzynką usterek (brak nowych zgłoszeń).
W chwili tej historycznej migawki `master` pozostawał niescalony;
wynik wdrożenia opisano w bieżącej sekcji wyżej.

## Stan historyczny — 2026-11-03, po integracji do `master`

**Punkt odniesienia:** `master` na commicie
[`2596a5a00e272720a091bc92209b00fb2edffefd`](https://github.com/bogkom/GhidrAssist/commit/2596a5a00e272720a091bc92209b00fb2edffefd).
To **aktualna ocena implementacji i dowodów**, nie zastąpienie historycznej
tabeli „Audited baseline 2026-10-28” ani zmiana statusu wcześniejszych testów.
Roadmapa ma 18 *obszarów*, a nie 18 jednorazowych testów.

**Słownik:** `BAZA_WDROŻONA` = główna, ograniczona funkcjonalność jest już
w `master` i ma regresje; **nie** oznacza pełnej realizacji wszystkich
kryteriów. `CZĘŚCIOWO` = istnieje kod i/lub testy, ale pozostają wymienione
wymagania. `ODŁOŻONE` = zakres celowo poza bieżącym priorytetem.
`TOR_ZMIENIONY` = historyczny workflow został zastąpiony, a nowa
operacyjna automatyzacja nie ma jeszcze pełnej akceptacji. **Żaden z
18 obszarów nie jest tu formalnie oznaczony jako zamknięty w całości.**

| Obszar | Aktualny stan | Potwierdzony zakres w `master` | Co pozostało / kryterium domknięcia |
|---|---|---|---|
| **GA-01** RESET i inicjalizacja | **CZĘŚCIOWO** | Wektor RESET, ograniczony graf wywołań i źródłowe hipotezy osiągalności | Bardziej kompletna analiza międzyfunkcyjna, niepewne skoki/wyjątki; nie nazywać osiągalności wykonaniem |
| **GA-02** SIMCR/MM i epoki rejestrów | **CZĘŚCIOWO** | Źródłowe STORE, możliwe lokalne pierwsze zapisy, warunkowe SIMCR/TRAMBAR/CS/VBR | Spójne stany ścieżek między funkcjami, nieznane efekty i ograniczenia MM write-once; bez twierdzeń o zatrzaśniętym MM |
| **GA-03** pośrednie MMIO / P-code | **CZĘŚCIOWO** | Bounded CFG/P-code, lokalne rejestry adresowe, aliasy i konserwatywne nieznane STORE | Pełniejsze indeksowanie/aliasy i bardziej zaawansowane przepływy międzyblokowe/międzyfunkcyjne; brak fizycznej mapy |
| **GA-04** CSBOOT i CS0–CS10 | **BAZA_WDROŻONA** | Warunkowa, 12-wierszowa tabela okien i bezpieczne dekodowanie CS | Weryfikacja nietrywialnych warunków CSOR/CSPAR, źródeł i konfliktów na dodatkowych przykładach; nie twierdzić, że okna są aktywne |
| **GA-05** Review/Apply/Undo | **BAZA_WDROŻONA** | Jawne zatwierdzenie, preflight, izolowane transakcje/Undo, blokady niepewnych CS | Dalsza akceptacja zaawansowanych scenariuszy na kopiach; polityka zapisu API w produkcji pozostaje wyłączona |
| **GA-06** profile MCU | **CZĘŚCIOWO** | Audyt źródeł MC68332, preview TSV, kontrola PDF SHA i porównanie *deklaracji* profili | Zweryfikowany import kolejnych MCU z wydaniem/manualem/bitfieldami; preview nie rejestruje urządzenia |
| **GA-07** Analyze/raport/RAG | **BAZA_WDROŻONA** | Trzyczęściowe Overview, Full Evidence i wersjonowany eksport | Sprawdzać spójność nowych analiz, skróty i kompletne dowody, bez podwójnego liczenia |
| **GA-08** propozycje nazw | **CZĘŚCIOWO** | Preview, bezkolizyjne zatwierdzane nazwy *funkcji* w jednej odwracalnej transakcji; źródłowe podpowiedzi A-register | Zmienne lokalne, argumenty i wskaźniki oraz ich niezależny Review/Undo; nie nadpisywać nazw ręcznych |
| **GA-09** MMIO Explorer | **BAZA_WDROŻONA** | Filtracja MMIO/Go To Listing, read-only z ochroną przed zmianą programu | Poszerzenie klasyfikacji i doświadczenia użytkownika na kolejnych wariantach danych |
| **GA-10** bitfieldy | **CZĘŚCIOWO** | Udokumentowane wybrane pola SIMCR z literalnych pełnych słów MC68332 | Pozostałe rejestry/pola, wydania i zerowe/nieznane reset values; bez dopisywania bitów bez źródeł |
| **GA-11** IRQ/VBR | **CZĘŚCIOWO** | Statyczny spis kandydatów wektorów i odróżnienie exact-entry od wnętrza funkcji | Analiza VBR/przemieszczenia tablic i zależności ISR; bez dowodzenia aktywnego IRQ |
| **GA-12** analiza przyrostowa | **CZĘŚCIOWO** | Identyfikacja rewizji Program, anulowanie, cache gotowego etapu CFG w bieżącym procesie | Trwałe checkpointy i wznowienie po restarcie, częściowe per-funkcja resume; kontrola unieważnienia |
| **GA-13** pochodzenie zmian | **CZĘŚCIOWO** | Aktualny Ghidra SourceType, preflight, lokalne CSV i ochrona eksportu | Rzeczywista trwała historia autorstwa zmiana→decyzja→Undo; SourceType nie identyfikuje człowieka/AI |
| **GA-14** porównywanie firmware | **ODŁOŻONE** | Brak porównywania dwóch firmware; istniejące porównanie *manifestów MCU* to GA-06 | Najpierw schemat raportu i Ghidra Version Tracking; potem bezpieczne różnice CS/VBR/peryferiów |
| **GA-15** Agentic | **CZĘŚCIOWO** | Istniejące Query/Agentic, ograniczanie kontekstu, polityki i wyniki źródłowe | Domknięcie długich przebiegów, cache/paginacji/przekazań oraz ocena regresji bez dublowania narzędzi |
| **GA-16** PDF/RAG | **CZĘŚCIOWO** | Strony fizyczne, niejednoznaczne folio, ostrożny odczyt kandydatów tabel, ograniczenia rozmiaru | Wiarygodne ekstrakcje tabel pól/offsetów z wersją źródła; odrębna walidacja strony drukowanej |
| **GA-17** testy / CI | **CZĘŚCIOWO** | 12.1.4 PUBLIC + Java, syntetyczne Ghidra/CodeBrowser/Xvfb, rollback i pakiety SHA | Niezależne testy zgodności starych przeniesionych profili, wybrane kopie ECU411 i dowody specyficzne dla nowych funkcji |
| **GA-18** Supervisor / automatyzacja | **TOR_ZMIENIONY** | Integracja opt-in Automation API v3, CLI, agent launcher; 10/10 wybranych testów Dell Precision, bez nowej pracy Supervisora | Zaprojektować API-first automatyczne wykonanie i raportowanie; historyczne GUI/headless Supervisora pozostają zatrzymane decyzją właściciela |

**Weryfikacja integracji:** PR
[#114](https://github.com/bogkom/GhidrAssist/pull/114),
[#115](https://github.com/bogkom/GhidrAssist/pull/115) i
[#116](https://github.com/bogkom/GhidrAssist/pull/116) są scalone;
końcowe `master` przeszło **11/11 workflow push SUCCESS**, w tym
[Ghidra 12.1.4 full build](https://github.com/bogkom/GhidrAssist/actions/runs/41694253605).
Wcześniejsze **10/10 wybranych hostowych testów Precision** dotyczyło
wyłącznie syntetycznego programu i określonego API — nie jest zaliczeniem
18 obszarów. Exact-head PR #114/#115/#116 miały odpowiednio
12/12, 13/13 i 14/14 CI SUCCESS; ich wyników nie należy przepisywać na
inne commity. `Issue #106` jest pustą otwartą skrzynką problemów,
a [Issue #98](https://github.com/bogkom/GhidrAssist/issues/98) zachowuje
osobną lukę testu migracji *starego profilu* użytkownika.

**Decyzja testowa 2026-10-31:** natywne GUI/CUA i headless timery
Codex Supervisora na Wyse zostały decyzją właściciela zatrzymane;
nie wolno zakładać ich ponownej aktywacji. Rozwój ma preferować
deterministyczne testy rzeczywistej Ghidry przez GitHub Actions/Xvfb
i nowe opt-in Automation API, z odrębnymi kategoriami dowodu
`CI`, `host-synthetic`, `manual-GUI`, `Supervisor-PASS`
i `INCONCLUSIVE/BLOCKED`.

**Priorytety dalszej realizacji:** (1) GA-01/02/03/11 — dokładniejsze,
ale nadal *statyczne* przepływy MCU; (2) GA-06/10/16 — weryfikowalna
wiedza o rejestrach; (3) GA-08/12/13 — bezpieczna edycja i trwałość;
(4) GA-14 — dopiero po zamknięciu schematów dowodów i akceptacji.
GA-17/18 to **metoda testowania wszystkich tych zadań**, a nie
osobna obietnica, że samo API automatycznie je zaimplementuje.

---

## Immutable engineering rules

- Ghidra target: **12.1.4 PUBLIC**, baseline for this work: `fix/hardware-analyze-focused-report-20261028`, commit `412448166ec5d9cc3750ee10d1ec215804ae5802` (draft PR #52), which itself builds on `codex/agentic-policy-and-evidence-fixes`. Do not substitute old `master` as a new-feature baseline without reconciling these changes.
- Preserve independent draft PRs #48–#50 and their local unpushed work. Reconcile overlap and obtain verification before closing or merging.
- **Static reachability ≠ execution**. Instruction-address order ≠ runtime order. MM may be write-once. Unknown call side effects and aliases must invalidate unjustified value claims.
- MCU-dependent information is conditional on a **manually selected, documented device**, never silently inherited by generic CPU32.
- Analyze is compact. Detail/uncertainty belongs in dedicated views; complete register catalog and explicit, undoable changes belong in Review / Apply.
- Public repository and Actions must never contain ECU411 firmware or its Ghidra project. On-host test copies only. Test artifacts contain non-sensitive summaries/hashes.
- GitHub Actions first; Supervisor plans pinned to immutable full 40-character commits. **Standing owner authorization for standard GA-01..18 local tests is already active on Wyse**, with revocable, fail-closed Supervisor policy; no new per-plan approval is necessary. Tests run only inside the approved dedicated test Goal/workspace, never a new Codex programming session.

## Scope mapping — exactly 18 tracked workstreams

The originating document has 18 *sections*, not 18 independent feature checkboxes. To avoid dropping any feature, the 18 implementation tracks below explicitly cover A–H, 13.1–13.7, RAG, verification, and autonomous test delivery. Section numbers 1–4 and 14,17,18 supply requirements and constraints across the tracks.

| ID | Source | Deliverable | Audited baseline 2026-10-28 | Acceptance / evidence |
|---|---|---|---|---|
| GA-01 | A | Reset vector / entry evidence and reachable initialization flow | **DONE (2026-12-08): formal exact-head acceptance; deterministic vector bytes, exact RESET entry policy and bounded static reachable/candidate/unknown states verified in source and genuine Ghidra** | **ACCEPTED:** validate vector bytes / entry, distinguish reachable/candidate/unknown |
| GA-02 | B | Path-conditional SIMCR/MM (write-once), TRAMBAR, CSBAR/CSOR/CSPAR and VBR epochs | **DONE (2026-12-08): formal exact-head acceptance; branch/alias/call uncertainty, exact addresses/widths and bounded source paths verified without first-execution claims** | **ACCEPTED:** branch/alias/call uncertainty preserved, addresses and source paths |
| GA-03 | C | Indirect MMIO via A/D registers, indexed modes, P-code LOAD/STORE, aliases | **DONE (2026-12-08): formal exact-head acceptance; alias joins, CALL barriers, indexed/P-code width semantics and byte-witnessed indirect JSR MAY evidence verified fail-closed** | **ACCEPTED:** synthetic alias joins, call barriers, no invented constants |
| GA-04 | D | Per-select CSBOOT, CS0..CS10 table in Analyze | **DONE (2026-12-08): formal exact-head acceptance; exactly 12 model-scoped rows with conditional start/end/size and explicit UNKNOWN/PARTIAL evidence** | **ACCEPTED:** 12 separate rows, start/end/size, missing values UNKNOWN, model scope |
| GA-05 | E | Safe CPU32-unknown vs model-specific Review/Apply | **DONE (2026-12-08): formal exact-head acceptance; generic CPU32 inherits no model maps; explicit Review/Apply, collision/rollback/persistence and native Undo/Redo verified in isolated CI** | **ACCEPTED:** no model-inherited unsafe maps; collision/transaction/Undo tests |
| GA-06 | F | Extendible sourced MC683xx profiles and conflict matching | **DONE (2026-12-08): formal exact-head acceptance; model/manual/page/bitfield/reset provenance is explicit, external conflicts remain preview-only, CMSIS-SVD/SystemRDL feasibility resolved without unsafe auto-import** | **ACCEPTED:** explicit model/version/page/bitfields/reset source; SVD/RDL feasibility |
| GA-07 | G | Compact 3-part Analyze: initiation, register history, CS map | **DONE (2026-11-27): formal report/GUI/RAG acceptance already recorded; canonical Overview + Full Evidence + export/RAG agreement verified** | **ACCEPTED:** UI/Markdown/RAG agreement, concise report, evidence links |
| GA-08 | H | Function, pointer and variable naming proposals | **DONE (2026-12-08): formal exact-head acceptance; collision-safe review-only naming, exact pointer variable identity, stale/conflict refusal, explicit Apply and native Undo/Redo verified in isolated Ghidra 12.1.4** | **ACCEPTED:** collision-safe preview, preserve user labels/types/storage, stale/conflict refusal, explicit consent, native Undo/Redo; A-register activity does not identify a decompiler HighVariable |
| GA-09 | 13.1 | MMIO accesses explorer with navigation | **DONE (2026-11-27): formal synthetic CodeBrowser/Xvfb + Automation acceptance already recorded; read-only filter/page/navigation behavior verified** | **ACCEPTED:** filterable function/instruction/value/access/confidence with Go To |
| GA-10 | 13.2 | Verified bitfield decode with provenance | **DONE (2026-12-08): formal exact-head acceptance; reviewed MC68332 fields decode only under explicit complete source conditions, all unsupported/unknown fields stay UNKNOWN** | **ACCEPTED:** unknown fields UNKNOWN; model- and edition-specific source |
| GA-11 | 13.3 | Interrupt / exception analysis including VBR and ISR paths | **DONE (2026-12-08): formal exact-head acceptance; image-zero/RESET/VBR/ISR/MM candidates remain bounded static evidence and are never promoted to active IRQ/ISR execution** | **ACCEPTED:** static candidates not treated as active IRQs |
| GA-12 | 13.4 | Resumable, version-aware incremental analysis | **DONE (2026-12-08): formal exact-head acceptance; Program/source identity, durable input fingerprint, invalidation and partial/completed resume/restart verified** | **ACCEPTED:** Program identity, input hash, invalidation and resume regressions |
| GA-13 | 13.5 | Human/analysis/AI origin of changes | **DONE (2026-12-08): formal exact-head acceptance; actual Ghidra SourceType classification, bounded durable rationale receipts, fail-closed audit and cross-JVM persistence verified** | **ACCEPTED:** check actual Ghidra 12.1.4 SourceType API; retain rationale and Undo |
| GA-14 | 13.6 | Firmware configuration comparison | **DONE (2026-12-08): formal exact-head acceptance; Version Tracking assessed as optional code-correlation aid, independent bounded MC68332 source evidence compared across two Programs, including source-scoped CS windows and VBR/peripheral candidates** | **ACCEPTED:** assess Ghidra Version Tracking first; source-safe CS/VBR/peripheral diff verified in real isolated two-Program Ghidra 12.1.4 |
| GA-15 | 13.7 | Agentic planning, indirect calls, context, pagination, stale cache | **DONE (2026-12-08): formal exact-head acceptance; bounded loss-aware evidence, revision-pinned pagination/history, run-local budgets/policy, cancellation/Program-switch guards and real ReAct→Automation API→CLI handoff verified in isolated Ghidra 12.1.4** | **ACCEPTED:** don't duplicate existing tools; budget/policy evidence regression |
| GA-16 | 15 | Physical PDF page/printed label, register tables, sourced RAG | **DONE (2026-12-08): formal exact-head acceptance; physical-page/printed-folio ambiguity stays fail-closed and publisher/index provenance is retained** | **ACCEPTED:** no auto-promotion of ambiguous PDF rows; page/edition evidence |
| GA-17 | 16 | CI, synthetic tests, isolated ECU411 project acceptance and rollback | **DONE (2026-12-08): formal exact-head acceptance; SHA-pinned Ghidra 12.1.4 build, artifact hashes and reversible real-Ghidra synthetic tests verified** | **ACCEPTED:** compile 12.1.4, record artifacts/hashes, reversible actual-Ghidra test |
| GA-18 | 17 + current decision | Automation API v3 + exact-head isolated GitHub Actions | **DONE (2026-12-08): formal exact-head acceptance; canonical v3/Bearer transport, exact Program/revision/SHA guards, explicit opt-in review-copy writes, quota/policy controls and real CodeBrowser ReAct/Review/Apply/Undo/CLI verified** | **ACCEPTED:** canonical/bounded v3 receipts, exact Program/revision/SHA pinning, explicit opt-in write policy, quota/policy safeguards, real isolated CodeBrowser Review/Apply/Undo and verified exact-head CI evidence |

## Dependency order and milestones

1. **Foundations/compatibility**: GA-17/GA-18, reconcile PR #48–#52 without disrupting installed #52; map existing Java APIs and tests.
2. **Reliable memory evidence**: GA-04 (initial deterministic table), GA-02/GA-03 (path state), GA-10 (bitfields), GA-05/GA-06 (device-scoped definitions). No false dynamic maps.
3. **Reset-rooted analysis**: GA-01, GA-11 and their prerequisites; then GA-07 combines initialization/history/map without dumping all registers.
4. **Investigation and safe edits**: GA-09, GA-08, GA-13; independent transactional and GUI regressions.
5. **Documentation and agent workflows**: GA-16, GA-15, GA-12; retain report provenance and avoid model token use for deterministic checks.
6. **Later comparison**: GA-14 after a stable report schema and Ghidra Version Tracking evaluation.

Each milestone: focused Java tests -> exact 12.1.4 extension build on GitHub Actions -> immutable candidate commit -> queue plan in private Supervisor repo -> fail-closed execution under the **already active standing owner authorization** -> verified isolated-Ghidra regression -> review and merge. A queued or artifact-verified plan is not PASS. Do not merge on planned rather than observed test results.

## First implementation batch

GA-04: add a pure, deterministic Markdown representation of the twelve MC68332 chip selects using the existing `ChipSelectModel.Window` decoder; unknown CSBAR/CSOR/CSPAR stays UNKNOWN. Integrate only as a **conditionally decoded** table in existing Hardware Analyze evidence, without claiming actual execution sequence, external wiring or firmware-derived active bus cycles. Keep all Review/Apply entries untouched.

For upcoming steps prepare independent Supervisor plans, each pinned to the corresponding **post-commit** GhidrAssist SHA. Do not queue speculative hashes or untested mutable refs.

## Explicitly deferred, not lost

Full MCU/peripheral emulation, physical CS electrical simulation, generic automatic hardware identification, and broad multi-firmware comparison remain out of the initial delivery, as required by original section 14.


## 2026-10-29 — GA-12 revision-aware read-only evidence (partial)

- New independent draft: `feature/hardware-versioned-analysis-cache-20261029`
  based on immutable PR #53 head `bd0a0a60eaa610e19581bd67fd16d29c637bfb8e`.
- Ghidra 12.1.4 `DomainObject.getModificationNumber()` changes on program
  edits, Undo and Redo; exact active Program object, language, original-import
  SHA-256 metadata, MCU profile selection and analyzer schema are part of
  the current scan's version check. Original SHA is *not* a live byte hash.
- Discard results if the source changes during asynchronous Analyze;
  do not publish stale RAG evidence. Invalidate cached hardware context on
  program edit/Undo/Redo, and refuse stale export/navigation/Review/Apply.
- When Analyze is repeated on an identical completed in-memory revision,
  reuse existing results without re-running the scan. This is a limited
  incremental optimization, **not** disk-backed resume or partially resumed
  CFG analysis. Those remain GA-12 TODO.
- CI: strict revision pure-Java regression plus complete 12.1.4 extension
  build; separate approved Supervisor real-Ghidra test required before merge.


## 2026-10-29 — GA-12 completed CFG stage resume and cancellation

- Draft branch `feature/hardware-resumable-cfg-stage-20261029`
  builds on immutable PR #60 head `a0dd587b8f60d47afdbf1a9725b6e0039dc87456`.
- A completed conservative CFG/P-code stage is cached first, keyed by exact
  Ghidra Program weak identity, analyzer schema, revision/Undo counter,
  language, original-import SHA-256 metadata and selected MCU profile.
- A later cancelled read-only inventory scan leaves the **completed** CFG
  stage available for same-revision retry. No half-processed function is
  interpreted as completed. A changed program/profile never reuses it.
- Analyze now supplies a real cancellable Ghidra TaskMonitorAdapter and
  Cancel Analyze button. Cancel never publishes partial RAG/Markdown/Apply
  evidence. Computed/reused checkpoint is labeled in completed report.
- This is **process-local completed-stage reuse**, not persistent disk
  checkpoints, interrupted-function continuation or cross-session resume.
- Gate: exact Ghidra 12.1.4 extension build and standalone negative stage
  tests, then local isolated Ghidra cancellation+Undo tests before merge.


## 2026-10-29 — integrated release candidate PR #67

- Branch `integration/hardware-tracks-20261029` is built on immutable
  PR #64 (and PR #60) and reconciles sibling PR #54–#66 functionality.
  It is a **draft integration candidate**, not a merge to `master`.
- Dedicated read-only RESET graph produces a set of recognized candidate
  direct-call functions, with recursion, unknown target and traversal caps
  preserved. The same immutable evidence is used for GA-01/02/03
  per-function write alternatives.
- Separate candidate word values for SIMCR/MM, TRAMBAR, CSBAR/CSOR/CSPAR
  are not interpreted as temporal register epochs. Chip Select state
  across functions or branch alternatives remains UNKNOWN.
- Compiles the full extension for Ghidra 12.1.4 and runs standalone
  adversarial tests. A green CI run is **not** local firmware acceptance.
  Prepare an *integration-specific*, artifact/SHA-pinned Supervisor plan
  after successful final-head CI; retain all old plans without automatic
  approval. Do not merge before real host integration verification.


## 2026-10-29 — GA-02/03 CFG-derived MMIO store evidence (#68)

- Independent dependent draft `feature/hardware-cfg-mmio-evidence-20261029`
  based on exact integration PR #67 SHA `85352509cd2de2e2dcc452eaf93c9ad49bedd0be`.
- A new source-only CFG/P-code report classifies resolved direct vs indirect
  register stores, full 16-bit literals, byte/long/unknown writes, and
  unknown-destination pointer aliases. It is separate from the direct
  Listing/XREF history to avoid double-counting as real execution.
- SIMCR write sites retain a saturated predecessor candidate range
  (0/1/2+) from within the modeled **same-function** CFG.
  Unknown calls, alias stores or control-flow limits force UNKNOWN,
  regardless of source-PC ordering or MM literal value. MC68332 MM bit
  is never declared a latched hardware configuration.
- New deterministic adversarial regressions and a full Ghidra 12.1.4 build
  required. No Review/Apply or Ghidra project modifications introduced.


## 2026-10-29 — GA-01/02/03 bounded within-function path possibilities

- Stacked draft `feature/hardware-cfg-store-path-relations-20261029`
  is based on exact PR #68 head `5b343d6da75f59785e1d3107dc42789a77be2565`.
- Read-only CFG pairwise path-existence between source sites for SIMCR,
  TRAMBAR, CSBAR/CSOR/CSPAR, bounded to 12 candidate writes per
  function and 1500 graph nodes per reachability query. The possible
  relations are A→B, B→A, both directions via cycles, no *modeled*
  connecting path, or UNKNOWN when budget is exceeded.
- Explicitly does **not** claim actual execution, feasible branch
  conditions or a unique chronological order after RESET.
- Generic CPU32 now suppresses concrete MC68332 register labels
  in the new CFG provenance table (addresses stay visible as hypotheses).
- Dedicated synthetic regression, full Ghidra 12.1.4 extension build
  and explicit host integration acceptance remain mandatory.


## 2026-10-29 — GA-01/02/03 read-only source-evidence CSV (stacked)

- `feature/hardware-initialization-evidence-csv-20261029` based on
  immutable PR #69 head `839767b3b688d3875a5f7a5481935269b95f1291`.
- Ghidra Hardware Analysis adds `Evidence CSV...`: separate,
  stable-schema, source-only STORE and CFG_PATH receipts, each
  `NEVER_AUTO_APPLY`. No accidental re-use as naming proposals.
- Export requires the identical current program revision and selected
  profile; profiles/edits invalidate old evidence. CSV injection guarded;
  file capped at 5000 records with omitted-row marker.
- Standalone schema regression + full Ghidra 12.1.4 build required.
  Real GUI and Undo/Redo acceptance remain pending Supervisor approval.


## 2026-10-29 — GA-01/02/03 unified source-site reconciliation (PR #72 candidate)

- Stacked branch `feature/hardware-unified-startup-evidence-20261029`
  based on immutable PR #71 head `bd206954ad9ca73f81804f836dd764e7729d3a6c`.
- Full-report startup alternatives now use a union of existing
  Listing/XREF candidates and CFG/P-code resolved direct/indirect stores,
  deduplicated by function+instruction PC+register-address.
- Each site carries independent LISTING/CFG origins; contradictory
  register identity, width, or literal degrades to UNKNOWN. Unknown
  destination aliases are counted as potential ANY-MMIO effects
  without inventing a specific register target. Byte/long/unknown
  writes never become confirmed 16-bit words.
- Generic CPU32 register labels in the new merged report stay
  UNVERIFIED_MCU_REGISTER. Source groups are still **static candidates
  only**, not execution events, proven reset epochs or physical CS maps.
- Deterministic synthetic conflicts/alias/duplicate tests and complete
  Ghidra 12.1.4 extension CI required before a pinned host plan; no
  changes to original program, RAG documents or user secrets.


## 2026-10-29 — GA-07 unified evidence summary without double-counting

- Three-part Overview remains compact, but section 2 now separately
  records unique function/PC/address source sites from both Listing/XREF
  and CFG/P-code, raw observations, deduplicated matches, conflicting
  candidate values and unknown-pointer aliases.
- Existing Listing count is deliberately not relabeled as runtime
  writes, and compiled CFG-only stores are not silently folded into
  historical Listing counts. No false execution or memory-map claims.
- Added pure Java summary/regression and full Ghidra build gate.

- Robustness follow-up: width=0 unmodeled P-code STORE now means
  UNKNOWN-width alias, rather than throwing an exception during a
  real Ghidra CFG pass. Synthetic regression covers this case.


## 2026-10-29 — GA-02/03 no lexical last-write-wins CS map

- The earlier per-function MM0/MM1 conditional CS table used a lexical
  address-ordered `Map.put` that could accidentally select the last
  source site even across branch alternatives.
- A standalone pure-Java source-consensus gate now includes a register
  only when **all observed candidate writes** have the same known
  full-word literal. Any different literal, partial-width or unknown
  write excludes the register and counts the conflict/unknown.
- The table remains a *conditional source sketch*, never a physical
  Chip Select configuration. Regression tests cover repeated agreeing
  literals, conflicting SIMCR values, unknown CSOR writes and
  reference-only sites. Full Ghidra 12.1.4 build gate remains.


## 2026-10-29 — GA-05 guarded CSBAR Review/Apply proposals

- Dependent branch `feature/hardware-csbar-review-gate-20261029`
  starts from immutable PR #72 head `f18904bd28fa7ff746b0ae7b5083671203f895e8`.
- Previously the Review/Apply CSBAR window source accepted every
  individual literal in the inventory, including MM0-addressed sites
  and contradictory assignments in alternative branches/functions.
- A conservative read-only gate now recognizes only exact MC68332 MM1
  source addresses for CSBARBT and CSBAR0..CSBAR10, requires a known
  full-word literal, and excludes a register entirely if any matched
  MM1 source disagrees or has an unknown write. Repeated agreeing
  sources result in one candidate, never a runtime event.
- The existing explicit user Review, Ghidra preflight, transaction and
  Undo semantics remain untouched. No automatic Apply is enabled,
  no reset-state or external CS activation is asserted.
- CI: pure Java negative safety tests and full Ghidra 12.1.4 build;
  local isolated GUI acceptance remains required before merge.


- GA-05 safety follow-up: absent `CS_WINDOW_*` proposals now
  receive `MANUAL_REVIEW` and `selectedByDefault=false`, not
  `READY` and automatically selected. Explicit operator selection
  and final confirmation are still necessary; existing preflight
  and Undo support are retained.


## 2026-10-29 — GA-05 Review proposals now consume unified CFG+Listing safety

- Stacked draft from PR #73 (immutable SHA `7b008b63c54c326023179b341e3d8d822736d868`).
- Read-only `HardwareCsbarUnifiedReview` consumes deduplicated Ghidra
  Listing + CFG/P-code candidate stores, rather than the historical
  Listing-only collection. Conflicting words, byte/long/unknown-width
  writes or unknown call/path hazards poison the affected register.
- An unresolved P-code pointer alias to an UNKNOWN destination may
  address any CSBAR; **all CSBAR memory-window proposals are suppressed**
  until a clean scan without such aliases. Generic CPU32 emits none.
  This may reject safe possibilities but never fabricates hardware state.
- The filtered immutable result is captured with the completed, versioned
  Analyze snapshot and is the only source used by Review/Apply.
  The source-gate status is visible in the Review dialog. Existing manual
  CS_WINDOW default and Ghidra Undo remain unchanged.
- Full Ghidra 12.1.4 build and synthetic safety checks required;
  real isolated host GUI acceptance remains pending.

- GA-05/13 review hardening: the revision token now guards local
  provenance CSV export before/after file dialogs, and guards Apply
  again **after** the final modal user confirmation. Same-Program
  identity alone is insufficient after Ghidra Edit/Undo/Redo.


## 2026-10-29 — GA-12 bounded CFG evidence capture, conservative Review

- Stacked on PR #74 exact head `68b665aa142f198745a08c0d7293dbedd7f43574`.
- Read-only CFG MMIO and A-register pointer-role source collectors
  now retain at most 12,000 and 8,000 records respectively, with
  explicit exact counts of discarded source sites.
- If the CFG walk or its source collector is incomplete, the unified
  CSBAR Review gate deliberately exposes **no speculative external
  CS-window proposals**; a truncated collector is not proof that
  an unobserved pointer store cannot alias a CS register.
- Extremely large CFG functions (over 50,000 nodes) and duplicate
  same-PC P-code STORE sites are marked as unresolved for pairwise
  path comparison rather than crashing Analyze.
- Source-limited A-register role hints are downgraded to PATH_UNCERTAIN,
  and reports label all omitted candidate counts. No half-processed
  CFG stage is cached as successful, no Ghidra DB edits are performed.
- Synthetic budget+fail-closed tests, full Ghidra 12.1.4 compile
  and real isolated host acceptance are required.


## 2026-10-29 — GA-02 bounded function-local possible first SIMCR sources

- Stacked draft `feature/hardware-simcr-local-first-paths-20261029`
  is based on immutable PR #75 head `52fbb1ce1f79ff189ff0a28a07d54e8bd6a037ed`.
- For explicitly selected MC68332, each recognized function
  containing a P-code candidate SIMCR write is analyzed using bounded
  Ghidra CFG successors. The result lists *possible first source-PCs
  within that function*, including different literal words in
  alternative branches, unknown values, unknown pointer/call effects,
  CFG cycles, missing edges and work-budget truncation.
- The model **cannot prove a first write since MCU RESET**, runtime
  path feasibility, chip-select configuration or write-once MM latch.
  Generic CPU32 remains outside this MCU-specific display.
- Dedicated pure Java branch/loop/alias/unknown tests and complete
  Ghidra 12.1.4 extension CI; actual on-host Ghidra acceptance
  remains a separate Supervisor gate.

## 2026-10-29 — authoritative GA-18 operational update

- Standing owner authorization covering all standard GhidrAssist
  GA-01..GA-18 tests is **granted, deployed and active on Wyse**.
  Confirmed `codex-supervisor-auto` systemd timer launched the PR #54
  dedicated Codex **test-only** turn at 09:24:15 Europe/Warsaw.
- Private verified real-host Supervisor results exist for
  **PR #53** ([issue #8](https://github.com/bogkom/codex-supervisor/issues/8)),
  **PR #54** ([issue #14](https://github.com/bogkom/codex-supervisor/issues/14),
  PASSED 09:32:49 Warsaw), and **PR #55**
  ([issue #16](https://github.com/bogkom/codex-supervisor/issues/16),
  PASSED 09:51:09 Warsaw). Each result is pinned to its own exact
  historical commit and GitHub Actions artifact.
- Supervisor standing-policy PR #9 remains unmerged to private `main`,
  but its approved functionality was already installed and exercised
  on Wyse using an audited pinned stack based on Supervisor PR #13.
  **Do not call operational activation unconfirmed solely because
  these source PRs remain open.** The auto-reload subfeature has
  not separately been proven by the manual thread reload.
- Later stacked integration PRs #67–#76 still need their **own**
  exact-commit real-Ghidra tests and positive Supervisor reports.
  In particular, a PR #55 success does not verify later source
  combinations or permission for unreviewed production merges.

## GA-06/10 — candidate 2026-11-05: strict physical PDF page claim audit

The read-only profile coverage counter previously accepted any `PDF page`
substring, including invalid, reversed and non-contiguous numbers.
`HardwareProfileAudit.physicalPage` now uses the existing shared
`ManualPdfPageClaim.hasSingleConsistentClaim` to reject misleading
labels. This validates **claim syntax only**, not PDF bytes, editions,
register facts or physical hardware. Needs Java21 and full Ghidra
12.1.4 PUBLIC/Java25 PASS on exact PR SHA. No user firmware or projects.

## GA-08/13 — candidate 2026-11-05: bounded function naming CSV export

The read-only legacy function-role naming CSV now retains at most 5,000
candidate rows and emits an explicit seven-column omitted-row sentinel
(`OMITTED_ROWS`, `INCOMPLETE_EXPORT_NEVER_AUTO_APPLY`). Untrusted cells
remain formula-safe and bounded. No Review/Apply permission or actual
function name is changed; full Ghidra 12.1.4 PUBLIC/Java25 and Java21
regressions require a fresh PASS on the exact candidate SHA.

## GA-08/13 — kandydat 2026-11-05: sprzeczne nazwy funkcji

`HardwareFunctionNamingReview` wykrywa teraz obserwacje jednego adresu
funkcji z różnymi bieżącymi nazwami, a nie wybiera ostatniej nazwy
z kolejności źródeł. Taki przypadek ma `EVIDENCE_TOO_WEAK`, pustą
propozycję i znacznik `CONFLICTING_SOURCE_NAMES`. Nie modyfikuje
Review/Apply/Undo ani Program. Wymagany odrębny CI PASS Java21 i
pełnej Ghidry 12.1.4 PUBLIC / Java25 na dokładnym SHA.

## GA-02/03/11 — candidate 2026-11-05: separate transitive effect frontier

The generic `HardwareCallEffects` memory STORE/MOVEC inventory now bounds
**scheduled** function PCs (not just examined functions), with an explicit
`TRUNCATED/UNKNOWN` marker after a distinct-call budget overflow. This is
separate from the previously integrated GA-02/03 SIMCR callsite budget.
Deterministic Java21 fixtures cover 12,000 distinct and duplicate edges,
unknown targets, budget validation, and preserve existing shortest-path /
cycle semantics. Full Ghidra 12.1.4 PUBLIC/Java25 CI required on exact PR
SHA. Read-only source evidence, not runtime vector/RESET activation.

## GA-01/11 — candidate 2026-11-05: vector target memo / bounds

Repeated vector slots sharing an exact function handler now reuse its
read-only transitive CALL effect summary within one report. Each numbered
vector remains separately counted and correlated with RESET; no persisted
cache or execution claim is introduced. Fail closed on more than 254
vector candidates, overlarge graph/RESET subsets, null targets and
invalid RESET addresses. Requires Java21, full Ghidra 12.1.4 PUBLIC /
Java25 and synthetic headless CI on the exact new SHA.

## GA-12 — kandydat 2026-11-05: ograniczony strumieniowy odczyt checkpointu

Trwały magazyn etapów używa teraz `BasicFileAttributes` bez śledzenia
linków i otwarcia docelowego pliku przez `NOFOLLOW_LINKS`. Po sprawdzeniu
rozmiaru dodatkowy niezależny limit `MAX_FILE_BYTES+1` zapobiega
nieograniczonemu `readAllBytes`, gdy plik urośnie lub zostanie podmieniony
między stat a odczytem. Przekroczony limit to cache miss, nie dowód
przeciw analizie. Java21 regresja obejmuje nieskończony strumień,
podzielone odczyty, plik o rozmiarze ponad limit i stare testy symlinków.
Wymagany pełny build Ghidry 12.1.4 PUBLIC / Java25 na SHA PR.

## GA-13 — kandydat 2026-11-05: bezpieczne komórki CSV dowodów CFG

`HardwareConfigurationEvidenceCsv` dotychczas rozpoznawał formuły
arkusza tylko przy pierwszym znaku `=+-@` i bez limitu długości pola.
Kodowanie pojedynczych komórek ma teraz limit 512 znaków UTF-16,
znacznik `SOURCE_TRUNCATED`, ochronę par zastępczych oraz sprawdzanie
formuł ukrytych po Unicode Cf i białych znakach. Format 14 kolumn,
limity wierszy, ostrożność CPU32 i zakaz Apply pozostają bez zmian.
Wymagany pełny CI Java21 i Ghidra 12.1.4 PUBLIC/Java25 na SHA PR.

## GA-02/03 + GA-17/18 — kandydat 2026-11-05: priorytet CALL i kontrola krawędzi

W analizatorze `HardwareInterproceduralMmEffects` wspólny budżet
16 384 adresów był konsumowany przez wszystkie wywołania w kolejności
adresów, zanim dotarto do funkcji wybranych do raportu. Dwufazowa,
deterministyczna ocena priorytetyzuje `interestingCallers` także przy
limicie wyświetlanych wierszy, pozostawiając `LIMITED/UNKNOWN` dla
nieprzebadanych, pozostałych wywołań. Źródłowy graf ograniczono do
200 000 krawędzi CALL (oprócz wcześniejszego limitu węzłów).
Regresja Java21 obejmuje 16 384 zamkniętych obcych celów, wybrany
kandydat MM za nimi, permutację kolejności i 200 001 krawędzi.
Wymagane testy GitHub Actions / Ghidra 12.1.4 PUBLIC / Java25 na
dokładnym SHA. Nie jest to dowód wykonania ani aktywnego MM.

## GA-17/18 — kandydat 2026-11-05: kontrolowany bootstrap Gradle w Actions

Po próbach PR #159 stwierdzono niezależne błędy sieciowego pobierania
Gradle 9.7.1 (timeout 10 s / HTTP 504), **przed testami produktu**.
Pilotaż obejmuje trzy workflow: pełny build rozszerzenia, GA-18 pakiet A
i siedem testów bezpieczeństwa syntetycznej Ghidry. W izolowanym
`RUNNER_TEMP`, po weryfikacji SHA oryginalnego ZIP Ghidry 12.1.4
PUBLIC, helper sprawdza stały adres dystrybucji Gradle i zmienia
**wyłącznie tymczasowy** timeout na 120 s, dwa ponowienia i backoff.
Nie zmienia wersji Gradle ani binariów. Osobna regresja shellowa
sprawdza pin, idempotencję, odrzucenie symlinków i obcych ścieżek.
Pełny CI na dokładnym SHA jest wymagany; nie wznawiamy Supervisora.

## GA-17/18 + GA-02/03 — kandydat 2026-11-05: SHA Gradle i kolejne testy

Po przetestowanym i scalonym pilotażu #163, kontrolowany bootstrap
Gradle w Actions obejmuje cztery dodatkowe regresje rzeczywistej
syntetycznej Ghidry (CALL-argument, branch-convergent return, leaf
return, two-hop CALL). Dodatkowo wymaga sprawdzonego oficjalnego
`distributionSha256Sum` dla Gradle 9.7.1 -bin, odrzucając niezgodne
lub zdublowane sumy. Stała wersja Gradle, niezmienione archiwum Ghidry,
izolacja `RUNNER_TEMP` i wyłączony Supervisor. Wymagany dokładny
PASS GitHub Actions na SHA nowego PR.

## GA-02/03 — kandydat 2026-11-05: nieznana szerokość zapisu przez CALL

Jedno- i dwupoziomowy analizator kontekstowy odrzucał zapisy z
ustalonym adresem, ale **nieznaną szerokością** (0/64 bitów),
jeżeli adres początkowy nie należał bezpośrednio do indeksu MMIO.
Przy zapisie zaczynającym się tuż przed SIMCR taki wynik nie
wyklucza objęcia jego bajtu MM. Wyróżniamy teraz nieznany alias
STORE zamiast deklarować brak kandydatów; tylko szerokości 8/16/32
mogą otrzymać precyzyjny kandydat. Java21 obejmuje kontrolę
zapisu sąsiedniego 8/32-bit, dwóch poziomów CALL i brak
niesłusznego awansu nieznanej wartości do zatwierdzenia.
Wymagane dokładne SHA CI Ghidry 12.1.4 PUBLIC / Java25 oraz
rzeczywiste syntetyczne przypadki Ghidry. Brak dowodu wykonania.

## GA-01/02/03 + GA-17 — kandydat 2026-11-05: limit krawędzi lokalnego SIMCR

Graf możliwych pierwszych źródeł zapisu SIMCR miał limit liczby
węzłów (50 000), ale nie sumy następców CFG. Rozbudowany zbiór
zdublowanych krawędzi mógł niepotrzebnie obciążać analizę mimo
małego budżetu odwiedzin. `HardwareSimcrLocalFirst.inspect`
odrzuca teraz ponad 200 000 krawędzi przed DFS, bez raportu
sugerującego kompletną analizę. Java21 regresje obejmują
dokładny próg, przekroczenie progu w jednym i dwóch węzłach,
prawdziwy cykl oraz niezmienność dotychczasowych wyników.
Wymagane CI Ghidra 12.1.4 PUBLIC / Java25 na SHA PR;
wynik pozostaje statyczny i nie dowodzi pierwszego wykonania.

## GA-02/03/12 + GA-17 — kandydat 2026-11-05: limit krawędzi solvera CFG

Rdzeniowy `HardwareDataflow.analyzeSlice`, wykorzystywany przez
analizę pośrednich STORE, przekazywanie rejestrów w CALL oraz wznowienie
checkpointów, limitował iteracje, ale nie sumę wszystkich referencji
następców CFG. Zbyt wiele zdublowanych krawędzi mogło obciążyć
każdą iterację mimo małego budżetu. Silnik odrzuca teraz ponad
200 000 krawędzi zanim rozpocznie analizę zimną lub wznowioną.
Regresje Java21 obejmują próg, 200 001 krawędzi, łączny
próg z dwóch węzłów, odmowę wznowienia niezgodnego grafu
i niezmienność wcześniej zamkniętych dowodów.
Wymagany pełny PASS Ghidry 12.1.4 PUBLIC / Java25 na SHA PR.
Wynik jest statycznym MAY/UNKNOWN, bez uruchamiania firmware.

## GA-02/03 + GA-17/18 — candidate 2026-11-05: indexed MMIO po dwóch CALL

Istniejący test headless potwierdzał dwa CALL i zapis `(A1)`,
lecz nie indeks `(A1,D1.W)` dekodowany przez rzeczywistą Ghidrę.
Osobny syntetyczny tryb `two-hop-indexed` weryfikuje 24-bitowe
adresowanie i indeks D1.W=-1, dwa niezależne konteksty A0/D0/D1,
brak sztucznej wartości D1 w trzecim kontekście, niezmienność
projektu i zakaz awansu do Apply. Java21 testuje też
niezgodne wartości indeksu na zbieżnych ścieżkach. Wymagany
pełny build Ghidra 12.1.4 PUBLIC / Java25 i rzeczywisty
syntetyczny headless PASS na dokładnym SHA PR.

### 2026-11-05 — GA-02/03/18 CPU32 indeks: luka rzeczywistej składni

Nowa syntetyczna Ghidra ujawniła konkretny brak dekodera:
rzeczywisty operand `(0x1,A1,D1w*0x1)` nie pasował do
`D1.W*1`. Zmieniono wyłącznie ścisłą gramatykę indeksu,
akceptując oba warianty i skalowanie `0x1/2/4/8`.
Dodano osobny test Java21 parsera i rzeczywisty test indeksu
przekazywanego przez dwa CALL; konflikt D1 lub brak D1
pozostaje nieznanym aliasem, a nie potwierdzonym zapisem.
Wymagany pełny CI na dokładnym SHA i checkpoint.

### 2026-11-05 — GA-02/03/18 MOVEQ: rozpoznanie natychmiastowej stałej

Rzeczywista syntetyczna Ghidra 12.1.4 pokazała
`moveq -0x1,D1` bez prefiksu `#`; poprzedni dekoder
odrzucał wartość D1 jeszcze przed zewnętrznym JSR.
`HardwareRegisterOperand.isImmediateToken` uznaje
ściśle numeryczny argument bez `#` wyłącznie dla `MOVEQ`,
a kod Ghidry wymaga ponadto rzeczywistego `Scalar`.
Dodano niezależny test Java21 i ponowiono rzeczywisty
dwupoziomowy test indeksowanego MMIO. Inne instrukcje
oraz nieznane indeksy pozostają konserwatywne.

### GA-02/03 + GA-17/18 — 2026-11-05: granica szerokości indeksu MCU24

`HardwareIndexedAddress` dopuszczał przesunięcia >32 bity,
które maskowanie do 24-bitowej przestrzeni MCU mogło zamienić
w pozornie prawidłowy adres MMIO. Gramatyka odrzuca teraz
za długi operand (>128 znaków UTF-16) i przesunięcia spoza
przedziału `-0x80000000..0xFFFFFFFF`. Kontrola działa
również w publicznym konstruktorze indeksowanego
`HardwareDataflow.Step`, aby syntetyczny graf nie ominął
parsera. Regresje Java21 obejmują obie granice i odrzucanie
przepełnień, zachowując składnię Ghidry 12.1.4 PUBLIC.
Wymagane pełne CI oraz rzeczywista syntetyczna Ghidra na SHA PR;
to dowody źródłowe, nie fizyczna mapa magistrali ani aktywny MM.

### GA-02/03 + GA-17/18 — 2026-11-05: indeks skalowany i zawijanie MCU24

Po PR #168 i #169 rozszerzamy rzeczywistą syntetyczną
Ghidrę o osobny tryb `two-hop-indexed-wrap`. Dwa
wywołania przekazują A0=0, D0 i dodatnie wartości D1.L
z ujemnym dolnym słowem: indeks `D1.W` po sign extension
i skalowaniu *2 zawija 24-bitowy adres do SIMCR
`0xFFFA00` albo `0xFFFA68`. Trzeciemu wywołaniu
brakuje D1 — wynik musi pozostać UNKNOWN. Java21
porównuje również indeks `D1.L`, który nie może dać
sztucznego trafienia do SIMCR. Test łączy rzeczywisty
Listing CPU32, dwa JSR, deterministyczny raport
MAY-only, niezmienioną rewizję Program i profil MC68332.
Pełny build Ghidra 12.1.4 PUBLIC/Java25 oraz wynik
GitHub Actions na dokładnym SHA są obowiązkowe.

## GA-02/03 + GA-17/18 — kandydat 2026-11-05: źródłowy cel pośredniego JSR

Po integracji #168–#171 istniejący mechanizm Automation API weryfikuje
ściśle sąsiadujące instrukcje CPU32 `MOVEA.L #entry,An; JSR (An)`
według rzeczywistych bajtów i zdefiniowanego, dokładnego wejścia
funkcji. Główny raport sprzętowy dotychczas nie pokazywał tego
wąskiego dowodu. Nowa sekcja `HardwareIndirectCallEvidence` ponownie
wykorzystuje **tę samą** weryfikację, rejestruje źródłowe
`adjacent_movea_immediate` oraz jawne nieznane i pominięte cele.
Nie dołącza dowodu do grafu RESET, nie promuje go do trwałego
checkpointu ani Review/Apply.

Osobny rzeczywisty syntetyczny test Ghidry 12.1.4 PUBLIC/Java25
weryfikuje dokładny JSR (A0), nierozpoznany JSR (A1),
niezgodny rejestr MOVEA/JSR i nieistniejący dokładny Function
target. Java21 testuje deterministyczną prezentację, limit 96
kandydatów i brak wnioskowania z nieznanych celów.
Wymagane SHA-pinned pełne CI na dokładnym HEAD PR. Nie oznacza
wykonanego wywołania, zapisu SIMCR, aktywnego MM ani fizycznej
mapy CS. GA-02/03 pozostają CZĘŚCIOWO.

## GA-06/10/16 — kandydat 2026-11-05: SYNCR z MC68332UM D-6/D-7

Po scaleniu #172, w oparciu o **oficjalny plik PDF NXP**
`https://www.nxp.com/docs/en/user-guide/MC68332UM.pdf`,
© Motorola 1995, Appendix D.2.3, drukowane D-6 i D-7
(fizyczne strony PDF **220 i 221**), dodajemy źródłowe
pola rejestru SYNCR: W, X, Y[5:0], EDIV, RSTEN, STSIM, STEXT.
Pola statusowe SLIMP/SLOCK oraz zarezerwowane bity 6/5
pozostają **UNINTERPRETED** przy analizie stałej zapisu.
Nie zgadujemy wartości po RESET, bieżącego stanu zegara,
ani uprawnień do automatycznej edycji.

Wymagane regresje Java21: dokładne maski, 7 cytowań
drukowana/fizyczna strona, wyłączenie statusów,
brak automatycznego dziedziczenia przez ogólny CPU32
i odrzucenie częściowych zapisów. Pełna kompilacja
Ghidry 12.1.4 PUBLIC / Java25 oraz rzeczywista
syntetyczna Ghidra mają przejść na dokładnym SHA PR.
Weryfikacja strony PDF nie zastępuje podpisu,
autentyczności wydania i lokalnego SHA pliku.

## GA-02/03 + GA-17/18 — kandydat 2026-11-05: pośredni CALL z NOP/MOVEQ

Po #172 osobny raport źródłowy rozpoznawał tylko sąsiadujące
`MOVEA.L #entry,An; JSR (An)`. Automation API obsługiwało już
dodatkowo do trzech bezpiecznych instrukcji `NOP/MOVEQ`
między nimi, ale dowodu nie pokazywano w analizie sprzętowej.
Nowy wspólny interfejs źródłowy podaje adres MOVEA,
potwierdzony cel i precyzyjny wariant pochodzenia.
Główny raport wymaga ponadto przynależności **wszystkich**
instrukcji do tej samej funkcji i pozostaje MAY-only.
Nieznane, niezgodne lub nieobsługiwane pośrednie CALL to UNKNOWN,
bez dodawania krawędzi RESET i bez automatycznego Apply.

Wymagany rzeczywisty izolowany test Ghidry 12.1.4 PUBLIC/Java25
z syntetycznym CPU32, test Java21, pełny build rozszerzenia
i PASS na dokładnym SHA. Historia #172 pozostaje zachowana;
GA-02/03 nie stają się z tego powodu ukończone.

## GA-02/03/18 — kandydat 2026-11-05: obcy XREF nie domyka pośredniego JSR

`AutomationCallPaths.index` ufał dowolnemu Ghidra
`ReferenceType.isCall()` do istniejącej funkcji jako
rozstrzygniętej krawędzi, także dla `JSR (An)`.
Tym samym ręcznie dodany odsyłacz `COMPUTED_CALL`
mógł tłumić `unresolved_calls` i raportować
`complete=true` bez dowodu wartości rejestru.
Poprawka ogranicza awans takich krawędzi do istniejącego
ścisłego dekodera CPU32 `MOVEA.L #entry,An` i dopuszczonych,
krótkich łańcuchów `NOP/MOVEQ`; pozostałe wywołania
obliczane są UNKNOWN, niezależnie od przypisanego XREF.
Nie ogranicza odsyłaczy dla bezpośrednich CALL.

Regresja w rzeczywistej syntetycznej Ghidrze 12.1.4
PUBLIC wstawia ręczny `COMPUTED_CALL` z `JSR (A1)`
do funkcji MMIO. Oczekuje `unresolved_calls=1`,
`complete=false`, braku pozornych ścieżek oraz
zachowania prawidłowego byte-proven `JSR (A0)`.
Wymagane pełne CI i dokładny SHA PR; statyczne krawędzie
nie stanowią dowodu przebiegu firmware ani aktywnego MM.

## GA-02/03/18 — kandydat 2026-11-05: fałszywe CALL-XREF na zwykłym NOP

Po scaleniach #174 i #175 wykryto pokrewną lukę:
`AutomationCallPaths.index` uznawał referencję typu CALL nawet
z instrukcji, która według Ghidry **nie jest CALL**.
Ręcznie dodany `COMPUTED_CALL` przy prawdziwym CPU32 `NOP`
mógł stworzyć fałszywie osiągalną funkcję zapisującą MMIO.

Nowy warunek wymaga prawdziwego `FlowType.isCall` oraz
braku `isComputed` przed wykorzystaniem referencji.
Oddzielny rzeczywisty test syntetycznej Ghidry 12.1.4
PUBLIC/Java25 dodaje do `NOP` testowy USER_DEFINED XREF
prowadzący do funkcji MMIO i wymaga **0 ścieżek**,
braku 0x700 w osiągalnych, `complete=true`.
Poprawny JSR (A0) nadal ma precyzyjny byte-proven target,
a nieznany JSR (A1) pozostaje INCOMPLETE. Wymagane
pełne GitHub Actions na dokładnym SHA, bez lokalnych
testów Wyse/Precision, zmian Apply ani twierdzeń o runtime.

## GA-01/11 — 2026-11-13: vector slot aliases versus distinct handlers (candidate)

A single exact-entry function may be referenced by several exception vector
slots. The read-only vector/RESET report now explicitly distinguishes
**displayed** distinct exact-entry handlers from additional displayed slots
aliasing those handlers. Existing vector-slot totals, STORE/VBR MAY evidence,
and source witnesses remain per slot, not independent execution observations.
Interior pointers are excluded from exact-handler alias counts. The display
limit (64 rows) is explicit: neither new count claims full-inventory coverage.
Java21 source regression covers unique, triply aliased, truncated and
interior-only fixtures. Required next gates: Java21 source regression,
Java25 full Ghidra 12.1.4 PUBLIC build, and isolated synthetic Ghidra
verification on the exact PR SHA; review and merge only after PASS.
This is static source evidence, not active VBR, ISR execution, latched MM,
or physical CS mapping.

## GA-01/11 — 2026-11-13: full-inventory alias totals, CI regression follow-up

PR #327 adds bounded full-inventory `distinctExactHandlers` and
`handlerAliasSlots` independently of the displayed row cap. Exact-entry
aliases are counted by function entry, while interior pointers remain
excluded. STORE/VBR source witnesses and effect summaries remain per
displayed slot; neither alias counts nor RESET reachability prove runtime
ISR execution or active VBR.

At head `8ca71a634ae27c72bfc42c20fe527811a678d73c`,
GitHub Actions run 43438678777 failed Java21 source regression with an
NPE in the legacy Summary constructor for a null inventory. Other 25
reported workflows completed successfully, including the extension
build and isolated synthetic Ghidra workflows. Follow-up commits
`1bc8e62492d698f5046381b2d3d9c359ad6e18d0` and
`ab1d9774162c1ce93921005726292a3127d599d1` route invalid
legacy input to canonical validation and extend negative regression
to both constructor forms. New head still requires exact-SHA Java21,
Java25 build, isolated Ghidra, review and merge. GA-01/11 PARTIAL.

## GA-01/11 — 2026-11-13: PR #327 integrated checkpoint

PR #327 merged to `master` at `078f1e55753310dc2cffcf93eaa7733cf8bb9eb2`.
Exact tested head: `883e59326ee5aeb31b847a099fe013cceb787562`;
26/26 GitHub Actions workflow runs completed SUCCESS, including
Java21 vector/RESET source regression, extension integration build,
and isolated synthetic Ghidra workflows. No unresolved inline review
threads; PR was mergeable and up to date with `master` (behind 0).
The integrated behavior counts full-inventory exact-entry ISR handler
aliases independently of displayed-row cap, excludes interior pointers,
and retains displayed-only STORE/VBR witnesses. These remain static
source observations, not proof of active ISR/VBR or execution.
GA-01/11 remain PARTIAL pending the other formal roadmap criteria.

## GA-01/11 — 2026-11-14: PR #330 integrated full-inventory uncertainty

PR #330 merged into `master` at `ad6339d3966b043a2028a25bb488c2b1dd3bf1d1` from exact head `03b934dd5a545f12a361ad36976a28935f938634`. All 26 GitHub Actions workflow runs on that head completed SUCCESS, including Java21 vector/RESET source regression, Java25 extension integration build and isolated synthetic Ghidra workflows. Review threads: zero; branch behind master: zero; mergeability confirmed before squash. Full-inventory STORE and MOVEC/VBR UNKNOWN counts now complement full-inventory candidate counts independently of the 64-row display cap. Shared exact handlers reuse static analysis but each vector slot counts independently; interior pointers do not count as exact-entry effects. Legacy summary counts remain UNKNOWN rather than invented zeros. These are bounded static source claims only, not executed ISR, active VBR, latched MM, or physical CS mapping. GA-01/11 remain PARTIAL pending other formal criteria.


## GA-01/02/03/11 — 2026-11-14: PR #331 integrated RESET-to-handler witnesses

PR #331 was squash-merged into `master` at `70adc36a4b629702da0e8a32d516307b70942099` from exact tested head `9a8ed817b5232946ae9418b3eda378c35dc866a2`. All 26 reported pull-request GitHub Actions workflows on that head completed SUCCESS, including vector/RESET Java 21 source regression, extension integration build and isolated synthetic Ghidra workflows. No unresolved review threads; branch behind `master`: zero before merge. The bounded, deterministic read-only direct-CALL BFS reports shortest static RESET-to-exact-vector-handler chains, shared-handler aliases, interior-pointer refusal, missing roots and uninspected frontiers. Limits are 8 CALL levels and 100 visited functions. A static path is not executed flow, active VBR/ISR, latched SIMCR MM or physical mapping. This is an integrated functional checkpoint, not formal GA-01/02/03/11 completion; broader cross-function proof and remaining acceptance gates stay PARTIAL.


## GA-01/02/03/11 — 2026-11-14: PR #333 integrated handler-inventory uncertainty

PR #333 was squash-merged into `master` at `b7d09d169aae3caf3c8c25bf16538ef256b00729` from exact tested head `6a6cd15c6b97aa4c803c6b3267b5999112cab9e9`. All 26 reported pull-request GitHub Actions workflows completed SUCCESS, including the Java 21 static vector/RESET regression, Java 25 extension build and isolated synthetic Ghidra workflows. Branch was behind `master` by zero commits, mergeable, and had no unresolved inline review threads. The read-only RESET-to-handler correlation now distinguishes exact handlers absent from the recognized function graph (`UNKNOWN_HANDLER_NOT_IN_GRAPH`) from known but disconnected handlers (`NOT_OBSERVED_WITHIN_BOUND`); incomplete CALL surveys remain `UNKNOWN_FRONTIER`, interior pointers remain refused. This is a bounded static observation, not evidence of execution or active VBR/ISR. GA-01/02/03/11 remain PARTIAL; further formal criteria and independent acceptance evidence are required.


## GA-01/02/03/11 — 2026-11-14: decoder bounded-scan follow-up (PR #336)

The Ghidra Listing adapter now enforces its 200,000-instruction budget against
**all inspected instructions**, including discarded or ambiguous records,
instead of only retained decoded records. MOVEC operand-decoding exceptions
mark the scan incomplete rather than escaping as an unclassified failure.
Source regression adds overlapping-owner coordinate conflicts and preserves
observed sites under incomplete input without allowing RESET correlation.
These are candidate changes, not a Ghidra decoder PASS: exact-head Java 21,
Java 25 full build, and genuine isolated CPU32 Ghidra positive/negative
STORE and MOVEC-to/from-VBR fixtures remain required before review/merge.
Static reachability and decoded instructions do not prove execution or active ISR.


## GA-01/02/03/11 — 2026-11-15: PR #336 headless launcher execution gate

The isolated CPU32 headless runner now uses a real subprocess deadline
(default 600 seconds, accepted range 1..3600) and fails closed on timeout,
including partial output that contains PASS markers. Its Python source is
parseable; previously literal backslash-n sequences in argument declarations
prevented startup and the timeout argument was not passed to subprocess.
The vector/RESET Actions workflow now includes `py_compile` and the
launcher contract suite (mock headless positive and negative cases), with
path triggers for the launcher and its tests. This suite does **not** prove
Ghidra CPU32 decoding. Required next: exact-head Actions Java21, Java25
extension build and actual isolated Ghidra 12.1.4 PUBLIC decoder execution,
then review/merge. No runtime ISR, latched MM or physical mapping inferred.


## GA-01/02/03/11 — 2026-11-15: structured decoder evidence correction (PR #336)

Corrected a blocking mismatch: both actual Ghidra scripts emit PASS followed by
structured counts, while the headless runner previously required a bare PASS
line. The runner now accepts exactly one complete preparer line
(`instructions=4 function=0x100 bytes=18`) and one complete verifier line
(`sites=2 positive=2 negative=2`), and rejects bare markers or wrong counts.
Updated mock-headless regression and acceptance instructions. This is a
source-level repair, **not** evidence that genuine Ghidra decoding passed.
The current candidate requires exact-HEAD Java 21 Actions, Java 25 extension
build, real isolated Ghidra 12.1.4 PUBLIC positive/negative run and review
before integration. Static decode is not execution, active MM/VBR/ISR or
physical hardware mapping.

## GA-01/02/03/11 — 2026-11-15: exact-checkout provenance gate (PR #336)

The isolated CPU32 headless launcher now verifies its requested 40-character
source SHA against the Git checkout HEAD and refuses modified tracked files or
unverifiable checkout metadata **before** launching the disposable Ghidra
process. The launcher regression derives the expected SHA from its own checkout
and adds a negative mismatched-SHA refusal. This does not verify the installed
extension artifact: its build/installation provenance remains a separate
formal acceptance requirement.

On prior candidate SHA `fd5bb323d793cd7af925e953f6c1a2e9a0e8df5e`,
GitHub reported SUCCESS for vector/RESET Java 21 source regressions and
Hardware Analysis extension integration build, but the independent
GA-02/03 scaled-index CPU32 workflow reported FAILURE. These outcomes do
not certify the subsequent candidate commits. On this new candidate,
exact-head Actions, actual isolated CPU32 STORE/MOVEC Ghidra execution,
extension artifact provenance and review are still required. No formal
GA-01/02/03/11 completion or integration claimed.

## GA-01/11 — 2026-11-15: incomplete p-code and instruction-boundary evidence (PR #336)

The read-only Listing decoder now refuses a complete negative STORE inventory when Ghidra supplies an empty p-code array, and marks instructions spanning outside their owning function body as incomplete. This preserves independently observed effects without treating missing decoding as proof of absence. The CPU32 fixture guidance was updated; no actual Ghidra result is inferred from these source changes. At the prior head `4c0a85b762bc824ec401268399dabcb12057f2ee`, GitHub reported SUCCESS for the vector/RESET regression and extension integration build; these results do not cover this new HEAD. Still required: Java 21/25 checks on exact final SHA, genuine isolated CPU32 STORE/MOVEC test, installed-extension provenance, review and integration. GA-01/02/03/11 remain PARTIAL.


## GA-01/11 — 2026-11-15: decoded-site stale-evidence negative control (candidate)

PR #336 extends the isolated genuine CPU32 Ghidra verifier with a third
negative phase: after clearing MOVEQ and MOVEC-to-VBR, clearing the remaining
STORE must yield an empty decoded effect inventory and `incomplete=true`.
This guards against stale positive evidence after Listing mutations in a
disposable synthetic program. The headless launcher now requires
`negative=3`, and its mock-only regression rejects the previous `negative=2`
marker. These edits are **not** evidence of a genuine Ghidra PASS. Required
before merge: Java21 source regressions, Java25 extension build, genuine
isolated Ghidra 12.1.4 PUBLIC preparer/verifier on the exact PR SHA, artifact
provenance, review. No execution, active MM/VBR/ISR, or physical CS mapping
is inferred. GA-01/02/03/11 remain PARTIAL.


## GA-01/11 — 2026-11-15: recovery-marker regression correction (PR #336)

The mock-headless regression previously attempted to remove `recovery=1`
from an expected `recovery=2` marker, leaving the marker unchanged and
allowing that negative test to pass without exercising the intended rejection.
The source test now mutates the actual `recovery=2` evidence and checks
missing, zero and excessive recovery counts, as well as incorrect positive
and negative totals and nonzero subprocess exit. This repairs **test coverage**,
not CPU32 decoder behavior. Commit `914724971ca55c19dd70e46a0b4b1e720d87c0f6`
is a candidate checkpoint, not a PASS claim. Exact-head Java21/Java25 Actions,
genuine isolated Ghidra CPU32 execution, installed extension provenance and
review are still required before integration. GA-01/02/03/11 remain PARTIAL.

#### GA-01/11 PR #336 evidence-contract checkpoint — 2026-11-15

On `work/ga01-11-ghidra-decoded-sites-20261114`, repaired the mock headless launcher regression so mutated evidence counts and nonzero exit are checked against real newline-separated full PASS lines, rather than accidental literal `\\n` strings. Added near-valid full-marker and post-PASS failure negative cases; synchronized CPU32 fixture documentation with `negative=4 recovery=2`. These are **unverified source changes** until exact-head Actions execute. Java 21 regression, Java 25 extension build, genuine isolated Ghidra 12.1.4 PUBLIC positive/negative/recovery run, installed artifact provenance, review and merge remain required. No formal GA-01/02/03/11 status change.


## GA-01/11 — 2026-11-16: CI failure diagnosed and contract regression corrected (PR #336)

On exact head `645b752386d4d85caf1d4f57410890ecb26b3707`, 25 of 26 PR-triggered Actions workflows succeeded; vector/RESET Java 21 source workflow run `43778000042` failed in the mock-only launcher suite (23/24 tests passed). The failing `test_ordering_guard_is_executed_not_escaped` searched the *entire test source*, thereby matching its own assertion string, rather than detecting a broken execution path. The behavioral test `test_verifier_must_follow_preparer` already rejects reversed real newline-separated markers. The follow-up removes the self-matching source assertion and adds a duplicate-preparer rejection. This is a source regression repair, **not** a genuine CPU32 Ghidra PASS. Exact new-head Java21/Java25 checks, installed-extension provenance, isolated Ghidra 12.1.4 PUBLIC STORE/MOVEC positive/negative/recovery run and review remain required. GA-01/02/03/11 remain PARTIAL.

### GA-01/11 genuine CPU32 evidence checkpoint — 2026-11-16

On PR #336 head `90196f3291161e4e3f6e928a175f145ec1227093`, Actions run [43837659455](https://github.com/bogkom/GhidrAssist/actions/runs/43837659455) reported Java 21 source/mock job SUCCESS but genuine Ghidra 12.1.4 PUBLIC job FAILURE. Official release download, Java 25 extension build/install and disposable CPU32 preparation succeeded; verifier failed at `positive p-code STORE not decoded` at 0x100. This is an observed **negative genuine-Ghidra result**, not an accepted decoder. Follow-up on the same PR adds a diagnostic p-code witness and corrects the launcher to parse Ghidra's actual INFO/GhidraScript-prefixed evidence lines with strict source, order and conflict checks, plus source-level positive/negative regressions. Require fresh exact-HEAD Actions and actual p-code output before deciding whether the CPU32 instruction semantics or production decoder must change. No formal GA-01/11 PASS or merge yet. Static decoded source is not execution, active MM/VBR/ISR, or physical mapping.


### GA-01/11 — 2026-11-16: genuine CPU32 RAM-output p-code correction (PR #336)

Genuine isolated Ghidra 12.1.4 PUBLIC Actions run [43854611969](https://github.com/bogkom/GhidrAssist/actions/runs/43854611969), source `1fceb383380d3a26e91c1206cf5cf103cc12bfe2`, **FAILED** at 0x100. The observed `MOVE.W #0x40ca,($00fffa00).L` p-code uses `COPY` to a `ram` output varnode (offset `0xfffa00`, size 2), rather than an explicit `STORE`. This is a real decoded memory effect, not proof of execution or active MM. PR #336 now recognizes both explicit `STORE` and `COPY` with typed memory-space output, excluding register/unique outputs, and updates the genuine fixture's positive and negative controls. These follow-up commits are **unverified** until exact-head Java 21, Java 25 build, and genuine isolated CPU32 Ghidra workflow rerun. The four negative and two recovery phases, extension provenance and review remain required before merge. GA-01/02/03/11 remain PARTIAL.


### GA-01/11 — 2026-11-16: genuine CPU32 PASS and extension installation provenance (PR #336)

GitHub Actions [run 43934878278](https://github.com/bogkom/GhidrAssist/actions/runs/43934878278) completed both Java 21 source regression and genuine isolated Ghidra 12.1.4 PUBLIC Java 25 build/headless jobs with SUCCESS on PR merge checkout `a40e3d963d16382f93051144b9f93340228372a0` (PR head `a061a938db7b8b8a8e3f1e282cd84c3f1c3a9e8c`). Genuine script evidence: `sites=2 positive=2 negative=4 recovery=2`, and the runner emitted `GA01_CPU32_HEADLESS_PASS`. The archived evidence is [artifact 14259354480](https://github.com/bogkom/GhidrAssist/actions/runs/43934878278/artifacts/14259354480). This is a **real synthetic headless result on the PR merge checkout**, not proof of an exact PR-head run or formal GA-01/11 acceptance.

Follow-up on the same PR adds an installation provenance gate comparing SHA-256 of every installed extension ZIP member against the freshly built archive and requiring at least one JAR. This new gate is unverified until its own Actions execution. A successful archive comparison proves installation bytes, **not** runtime classloader provenance. Before merge, verify new-head CI, inspect the complete PR diff and dependency checks, and preserve static-evidence limits: reachable is not executed; source SIMCR/MM or MOVEC/VBR does not prove active hardware state.


### GA-01/11 — 2026-11-17: repair runtime provenance workflow candidate (PR #337)

The initial runtime-class-origin candidate at `faed3b46878af233ab5dc922d8e2c0c372b53530` had a malformed inline Python heredoc in `.github/workflows/hardware-vector-reset-correlation.yml`: the artifact-upload step was accidentally embedded in the regular-expression statement. The only observed workflow run `43975628290` reported SUCCESS for a separate hardware-script compilation workflow; it did **not** establish this provenance gate. On the existing PR #337 branch, restored the complete Python verification and one `if: always()` evidence uploader, and added a Java 21 CI source-contract test that compiles all embedded Python heredocs and guards the runtime witness and artifact upload. These changes are candidates only until exact-head Actions and genuine isolated Ghidra 12.1.4 PUBLIC / Java 25 confirm loaded-class JAR origin. No formal GA-01/02/03/11 status change; no active MM, VBR/ISR, physical mapping or executed firmware is inferred.

### GA-01/11 — 2026-11-17: runtime provenance workflow repair (PR #337)

On the existing PR branch, removed a duplicated artifact-upload block and trailing Python statements outside the YAML `run` scalar, repaired the malformed runtime CodeSource regex, and constrained the witness to an exact `.jar` path with optional GhidraScript suffix. Extended source-contract regression to check padded INFO lines, malformed trailing content, duplicate markers, and a single uploader. Candidate commits through `4dde0c7a22ced9d6e6ee225163f931d0867d5590`; source edits alone are **not** Java 21/25, genuine Ghidra, or formal acceptance evidence. Required: exact-head Actions results, actual runtime `GA01_RUNTIME_CLASS_ORIGIN_PASS`, review, then integration. No inference of execution or active MM/VBR/ISR/physical map.

### GA-12 — 2026-11-17: exact-head CI failure and checkpoint fixture binding (PR #338)

Actions [44052202266](https://github.com/bogkom/GhidrAssist/actions/runs/44052202266) on head `94072e77a0e3b027ee10840041f9542b6cbc262d` reported **genuine-cpu32-headless SUCCESS** (Java 25 build, isolated synthetic Ghidra 12.1.4 PUBLIC, structured JSON assertion and runtime class origin) but **static-correlation FAILURE**: two new fake-launcher tests wrote literal `\\n` into `application.properties`, so release preflight rejected the mock before reaching the intended assertions. Fixed both mock metadata fixtures and executable shell newlines on the existing PR branch (`21303d3f`); strengthened genuine JSON validation to compare the exact CPU32 fixture digest and require the complete expected schema (`bc54d0c5`). These latter changes require fresh exact-head Java 21/25 Actions and review; no PASS is claimed for the updated head, no merge or formal GA-12 closure. The isolated test does not prove MCU execution or active MM/VBR/ISR.

### GA-12 — 2026-11-17: structured CPU32 checkpoint integrated (PR #338)

PR [#338](https://github.com/bogkom/GhidrAssist/pull/338) head `68f95f687daeb8874885f0539ca0f9d6dbd1ef69` passed exact-head [Actions 44061104934](https://github.com/bogkom/GhidrAssist/actions/runs/44061104934): `static-correlation` (Java 21 source regressions) SUCCESS and `genuine-cpu32-headless` (Java 25 extension build and genuine isolated synthetic Ghidra 12.1.4 PUBLIC) SUCCESS, including structured JSON integrity, SHA-256 fixture/log binding and runtime decoder provenance gates. Previous Maven Central HTTP 429 was transient; rerun succeeded. Reviewed four changed files and verified the PR branch was 17 commits ahead, zero behind `master`, mergeable. Merged with commit `7f5bd6772ce1f13230df497ac0d1d21e0e2c93b7`. This accepts the **structured isolated CPU32 evidence checkpoint**, not all formal GA-12 persistence/recovery requirements; GA-12 remains PARTIAL until the remaining roadmap criteria are demonstrated. Static synthetic evidence is not executed firmware, active MM/VBR/ISR or physical mapping.


### GA-12 — 2026-11-18: two-site persisted annotation witness integrated (PR #345)

PR [#345](https://github.com/bogkom/GhidrAssist/pull/345), exact head `d60b941b5727edc6b1f7a795de59472872159c32`, passed [Actions 44320693809](https://github.com/bogkom/GhidrAssist/actions/runs/44320693809): source-regressions SUCCESS and genuine-project-reopen SUCCESS (official Ghidra 12.1.4 PUBLIC, Java 25, disposable CPU32 import, seed PLATE at start and EOL at +2, close, snapshot, reject corrupted copy, restore, reopen and verify both annotations). [Actions 44320693619](https://github.com/bogkom/GhidrAssist/actions/runs/44320693619) compiled standalone scripts against the installed Ghidra API successfully. Four-file diff reviewed; merge commit `92f3d4173b25900c28281f4f7476ea978cf07f83`. This is evidence of two persisted analysis annotations, **not** Apply/Undo transaction replay, a complete Java 25 extension build, or formal GA-12 PASS. GA-12 remains PARTIAL; next acceptance should exercise authorized Review/Apply/Undo state transitions and post-reopen rollback on a disposable program, including negative/recovery controls. No live ECU or physical MCU mapping was tested.


### GA-12 — 2026-11-18: user-defined symbol persistence candidate

On `work/ga12-symbol-persistence-20261118`, extend the existing disposable CPU32 reopen acceptance beyond PLATE/EOL comments to a USER_DEFINED primary label at fixture offset +4. Seed refuses any pre-existing primary symbol or either comment; verification requires the exact label name and SourceType after offline snapshot/restore and a fresh Ghidra process. Add a second headless negative invocation that attempts reseeding the restored project and must report the explicit refusal without emitting a seed-success marker. The source-contract regression also guards the new symbol checks. This is a **candidate**, not a confirmed Ghidra PASS: exact-head Java 21 source checks, Java 25 full extension build, genuine Ghidra 12.1.4 PUBLIC run, review and integration remain required. The test does not exercise authorized Review/Apply/Undo transaction persistence; GA-12 stays PARTIAL. No original ECU411 or production profile is involved.

### GA-12 — 2026-11-18: PR #346 symbol persistence integrated

PR [#346](https://github.com/bogkom/GhidrAssist/pull/346), exact tested head `c676f30ef93858a4b820e1be59ab67ab692c561f`, passed [Actions 44353907822](https://github.com/bogkom/GhidrAssist/actions/runs/44353907822): `source-regressions` SUCCESS and `genuine-project-reopen` SUCCESS using isolated official Ghidra 12.1.4 PUBLIC on Java 25. The genuine headless test seeds PLATE/EOL comments and a USER_DEFINED primary symbol, closes the synthetic CPU32 project, snapshots and restores it, rejects a corrupt snapshot, verifies the three analysis objects in a new process, and rejects a second seed. [Actions 44353907766](https://github.com/bogkom/GhidrAssist/actions/runs/44353907766) reports standalone script API compilation SUCCESS. Four-file patch reviewed; merged as `a83f433551f3e4f76e39c67a7da419933fbc8460`. Evidence is **not** a full Java 25 extension build, Java 21 source regression, GUI acceptance, or persisted Review/Apply/Undo replay. GA-12 remains **PARTIAL**. Next substantive acceptance: authorized Review/Apply/Undo plus reopen/rollback with negative controls on disposable programs.


### GA-12 — 2026-11-19: authorized persisted annotation cycle candidate (PR #348)

On the existing PR branch, added `GA12AuthorizedAnnotationCycle.java` and a genuine isolated headless acceptance sequence on a fourth restored synthetic CPU32 project: deny an unauthorized apply and reopen to prove nonmutation; explicitly authorized apply of the EOL annotation; reopen and verify applied state; explicitly authorized compensating rollback; reopen and verify the original comments and USER_DEFINED label. The workflow and source-contract regression now require both negative and positive markers. This tests a **durable compensating rollback** of one annotation, **not** Ghidra's in-memory Undo history or the product Review/Apply API. These commits have no confirmed exact-head Java 21, full Java 25 extension build, or genuine Ghidra execution evidence yet; do not mark GA-12 PASS or merge before review and required checks. No ECU411 or production project is accessed.


### GA-12 — 2026-11-19: duplicate persisted transition negative controls (PR #348)

On the existing PR #348 branch, the disposable CPU32 annotation cycle now attempts a second authorized Apply after the first persisted Apply and a second authorized rollback after the compensating rollback. Both must produce explicit precondition rejection; independent new Ghidra headless processes must confirm the applied state and then the original PLATE/EOL/USER_DEFINED objects were not changed. The source contract and CI require `GA12_DUPLICATE_APPLY_NONMUTATION_PASS` and `GA12_DUPLICATE_ROLLBACK_NONMUTATION_PASS`. Previous Actions 44455523824 and 44455523844 succeeded for prior head `98ad97496e1ef4fb60efb1d573366c79388e7eb1`, **not** this change. Require exact-head CI, Java 21 source regression, Java 25 full extension build and review before merge. This remains a standalone script witness, not the product Review/Apply/Undo API; GA-12 stays PARTIAL. No production project is involved.

### GA-12 — 2026-11-19: cross-object transition guard (PR #348)

The isolated authorized annotation cycle now refuses Apply, verify-applied and rollback if the independent PLATE comment or USER_DEFINED primary label differs from the persisted baseline. This prevents an EOL-only transition from falsely passing when another analysis object has changed. Source-contract regression checks both guards. Commits `d734e435e8f36ebb4b82d8808636edda72a71596` and `92cc04078205b07c6c19f87a83ae592ab3cd9d5b` are candidate changes, **not** Java 21, Java 25, genuine headless or formal GA-12 PASS evidence. The standalone script still does not exercise product Review/Apply/Undo. Exact-head checks and review required before merge.

### GA-12 — 2026-11-19: Java 25 workflow repair checkpoint (PR #348)

On the existing PR branch, repaired a malformed workflow step in `.github/workflows/ga12-isolated-project-copy.yml`: the JAR archive assertion had absorbed a subsequent `shell`/`run` step and duplicated the genuine smoke and evidence upload. The corrected workflow now has one full Java 25 `buildExtension` job step, one genuine disposable CPU32 reopen smoke step, and one evidence uploader including the extension ZIP digest. Added a source-contract regression guarding unique step names and archive/build evidence. Candidate head `df3936c715c947018ec345ca2fed216f4f4ad55d`; **no exact-head Actions PASS is claimed**. Java 21 source regression, Java 25 full build, genuine isolated Ghidra, product Review/Apply/Undo, review and merge still require independent verification. The witness exercises a standalone compensating annotation cycle, not the extension's product Review/Apply/Undo.

### GA-12 — 2026-11-19: exact-head CI failure triage and JAR gate repair (PR #348)

[Actions 44501675305](https://github.com/bogkom/GhidrAssist/actions/runs/44501675305) on `17939637c604234c9a8aa218cc69b2dda2fe686f` failed two separate gates: Java 21 source contract incorrectly rejected the valid `shell: bash` field inside the build step; Java 25 `buildExtension` itself reported BUILD SUCCESSFUL, but the subsequent ZIP JAR matcher used a double-escaped regex and exited 1 before genuine headless execution. The existing branch now checks one shell and one run block, corrects the JAR regex to match `.jar`, and adds regression for double escaping (candidate commits `88a57579819eb1aa01a529cdd3f663d43996c084`, `ff629944d27883a8478463cf55c9040111c51d9c`, `2abbecaf4ec220f06de2422dc0c546450c43f653`). These are **unverified new-head changes**, not genuine Ghidra PASS. The isolated standalone cycle remains distinct from product Review/Apply/Undo. Require exact-head Java 21 source regressions, Java 25 extension ZIP verification, synthetic headless acceptance, review and merge; GA-12 remains PARTIAL.

### GA-08 — 2026-11-19: matching label with missing register data (PR #349)

On the existing GA-08 branch, production register preflight now treats a matching USER_DEFINED label over undefined register bytes as READY, not ALREADY_PRESENT. This permits the approved Apply transaction to define missing bytes while preserving the original symbol; fully defined matching labels remain idempotent. Added source regression for the READY-before-ALREADY_PRESENT ordering. Candidate commits `97abea630cffd7da2f16446db5726ad60f6ffe87` and `d75aff2ebe7ba27657ea39733b8de45ae3165ed4`. No exact-head Java 21/Java 25/Ghidra execution PASS is claimed. Next: isolated real HardwareApplyService transaction and Undo witness (matching label + undefined bytes, conflicting code/type, stale Review rollback), review, and CI before merge. GA-08 remains PARTIAL; never use production ECU411.

### GA-08 — 2026-11-19: genuine production Apply transaction witness candidate (PR #349)

On the existing GA-08 branch, added `tools/ghidra_scripts/GA08VerifyProductionApply.java`, loaded against the built **production extension JAR** inside a disposable CPU32 Ghidra project. The witness calls `HardwareApplyService.apply` through reflection and checks: an approved two-region batch encountering an existing user block must throw and roll back the earlier region; the user block must survive; a subsequent non-conflicting Apply must create the module; a repeated Apply must be idempotent. Wired the witness into the Java 25 full-extension workflow and bound source-contract checks to the real script and log markers. Candidate head is not yet an executed PASS: exact-head Java 21 regression, Java 25 build, isolated Ghidra headless, review and integration are required. This is a production **service** transaction witness, not proof of UI Review authorization, GUI Undo, or persistence after reopen. GA-08 remains PARTIAL. No original ECU411, physical MCU, Supervisor or host machine was used.

### GA-08 — 2026-11-19: full MEMORY batch preflight before mutation (PR #349)

On previous head `defd717e631a4e00724bafcdc755dee597e6666d`, [Actions 44614955542](https://github.com/bogkom/GhidrAssist/actions/runs/44614955542) confirmed Java 25 extension build SUCCESS and GA-08 source contract SUCCESS, but genuine headless witness FAILURE: `GA08 FAIL: earlier approved region survived a failed transaction`. The approved batch contained an earlier unmapped module followed by a conflicting user block. The service now preflights **all approved MEMORY rows** inside the transaction before creating the first block, while retaining live per-row rechecks and transaction rollback for subsequent mutations; REGISTER preflight remains ordered after parent region creation. Source regression guards the preflight-before-mutation ordering. This is a candidate repair, **not** a runtime PASS: require exact-head Actions and genuine Ghidra verification, investigate rollback behavior independently, then review/merge. UI Review, GUI Undo and reopen persistence remain unproven; GA-08 stays PARTIAL. Synthetic programs only.


### GA-08 — 2026-11-20: actual partial-write rollback acceptance candidate (PR #349)

The existing production-JAR synthetic CPU32 witness now distinguishes two failure classes. The stale MEMORY conflict is rejected during batch preflight (zero prior mutations). A second negative control approves a safe MEMORY row followed by an unmapped VBR_STRUCTURE row: the production service must create the MEMORY block, reject the later VBR row, roll back the transaction, and preserve an unrelated user block. The Java 25 extension workflow requires a distinct `GA08 PRODUCTION APPLY LATE ROLLBACK PASS: prior_mutations=1 surviving=0` marker, with source-contract checks for the witness and gate. This is a **candidate only** at head `6d8a8a205798d358875ab5c527a0e7210760d23d`; exact-head Actions Java 25, Java 21 source regression, genuine isolated Ghidra execution, review and merge remain unverified. In particular, no GUI Review/Undo or reopen persistence acceptance is claimed. No ECU411 or production project is touched.

### GA-08 — 2026-11-20: exact-head production Apply witness confirmed (PR #349)

At exact head `1940e8ed7720b4a45f2c10d319858bfa44607f9f`, [Actions 44651091046](https://github.com/bogkom/GhidrAssist/actions/runs/44651091046) completed SUCCESS. Job `build` explicitly reports SUCCESS for GA-08 source regression, complete Java 25 Ghidra 12.1.4 PUBLIC extension build, and the disposable CPU32 genuine production Apply/rollback step. The workflow requires separate exact user-owned block refusal, stale batch preflight, late rollback after script transaction boundary, and positive/idempotent Apply log markers; successful completion supports these headless assertions. This is not a Java 21 regression result, Swing GUI Review/Undo acceptance, or persisted state after project reopen. GA-08 remains PARTIAL and PR #349 remains Draft pending these distinct requirements, code review, and integration. Synthetic evidence only; no original ECU411, active MCU configuration, or physical mapping claim.

### GA-08 — 2026-11-20: late rollback user-object preservation candidate

On PR #349, extended the second real-Ghidra postScript to assert that **both** unrelated user-owned blocks (`GA08_USER_CONFLICT` and full-size `GA08_USER_EXACT`) survive the rejected late VBR transaction unchanged, in addition to absence of the partially created module. The Java 25 workflow now requires `GA08 LATE ROLLBACK USER BLOCKS PASS: conflict=1 exact=1`; the source-contract regression checks the witness and CI gate. Candidate head `61bd1d18898a47ab34e05c180d7446fab2086537` has **no confirmed exact-head Actions PASS**; earlier success on `1940e8ed7720b4a45f2c10d319858bfa44607f9f` does not transfer. Review, Java 21 source execution, Java 25 full build and genuine headless rerun, GUI Review/Undo and reopen persistence remain required. GA-08 PARTIAL; PR stays Draft.

### GA-08 — 2026-11-20: independent persisted production Apply reopen candidate (PR #349)

After the existing three-script disposable CPU32 production-JAR Apply/rollback sequence, a **second independent Ghidra headless process** now opens the saved `GA08ProductionCI` project using `-process ga08-synthetic.bin` (without importing a fresh binary). `GA08VerifyProductionApplyReopened.java` checks the persisted approved MEMORY module's name and length, both independently owned user blocks, and idempotent production `HardwareApplyService.apply` after reopen. The workflow rejects missing evidence markers and logged exceptions; the Java 21 source contract checks the second-process gate. Candidate commits `5a168c9381cdfa1405e32b0031264f4cc20badb7`, `761e60d8fe6b426ac120a46f5a2e7d34d423d799`, and `cd7125931cfe0e2d2f7168e06b135d143af11ab6` are **not** execution evidence. Prior head `61809a7e54e17a0cfc8c70ee18532b53c5566d20` had a successful extension workflow, but it did not contain this reopen test. Exact-head Java 21, Java 25, genuine reopened Ghidra, review and GUI Review/Undo are still required; GA-08 stays PARTIAL and PR remains Draft. The reopened test proves durable service-created MEMORY only, not product UI authorization or GUI Undo. Synthetic fixture only.

### GA-08 — 2026-11-20: independent reopen user-owned MEMORY refusal

At previous exact head `3daecee95d167529f4f6477adc88556ad96fe461`, [Hardware Analysis extension Actions 44671870273](https://github.com/bogkom/GhidrAssist/actions/runs/44671870273) completed SUCCESS: Java 25 full extension build, GA-08 source regression, production-JAR synthetic CPU32 Apply/rollback, and independent reopened-process durability step all succeeded. This does **not** establish Java 21 execution or Swing GUI Review/Undo.

The same PR #349 branch now extends the reopened-process witness: after confirming persisted approved MEMORY and two user blocks, it invokes production `HardwareApplyService.apply` against each persisted user-owned MEMORY row (overlap and exact-size) and requires refusal without changing user block names or the approved module. The workflow requires a separate `GA08 REOPEN USER OWNERSHIP REFUSAL PASS` marker and source-contract guards. This is a **new unverified candidate**; previous CI success cannot be transferred to the new head. Exact-head Java 21, Java 25 full build, real synthetic Ghidra, GUI Review/Undo, code review and merge remain necessary. GA-08 PARTIAL. No production ECU411 or physical MCU used.

### GA-08 — 2026-11-20: persisted user-memory geometry and properties (PR #349)

Exact head `f65ea0bc6a69341be7339a14fdfa6958da4f7dbc` passed the [Java 25 full extension workflow 44685191324](https://github.com/bogkom/GhidrAssist/actions/runs/44685191324), including production Apply/rollback, reopened persistence and post-refusal third-process steps. That workflow is not a Java 21 or GUI Undo acceptance. The same head also has unrelated failing GA-18 workflows; do not treat the entire commit as globally green.

On the existing PR #349 branch, the two independent reopen scripts now verify not only names and presence but **both user-owned blocks' exact sizes and noninitialized/nonmapped/nonexecutable properties** after production Apply and rejected Apply. The source contract asserts these cross-process checks. This guards against silent user-block geometry/property mutation that name-only checks would miss. The new candidate head must still pass exact-SHA source regression and Java 25 genuine Ghidra, then GUI Review/Undo, review and integration. GA-08 remains PARTIAL; synthetic disposable CPU32 only.


### GA-08 — 2026-11-20: unreadable exact-block negative control (PR #349)

The independent reopened-project production-JAR witness now rejects three permission impostors with the same name and exact MCU-module extent: executable, read-only, and unreadable. It invokes production preflight and Apply for each, asserts refusal and unchanged block identity, and restores read/write/execute flags and the original user name in `finally`. The Java 21 source contract and Java 25 real-Ghidra workflow now require the expanded `GA08 REOPEN PERMISSION REFUSAL PASS: executable=1 readonly=1 unreadable=1` evidence marker. Candidate head is **not** an execution PASS; exact-head Java 21, Java 25, genuine CPU32 headless, GUI Review/Undo and review/merge remain outstanding. GA-08 PARTIAL. Synthetic project only.


### GA-08 — 2026-11-20: independent third-process ownership refusal candidate (PR #349)

On the existing GA-08 branch, the third disposable CPU32 Ghidra process now checks both persisted user blocks for size, mapping and read/write/execute permissions, then calls the **production** `HardwareApplyService.preflight` and `apply` on each. Both must refuse, and the blocks must remain unchanged. GitHub Actions requires `GA08 THIRD PROCESS OWNERSHIP REFUSAL PASS` as well as the previous persistence marker; the Java 21 source-contract checks the production calls and nonmutation assertions. Candidate head follows commits `82055dcb`, `f3e2f1f4`, `535c89ac`; these edits are **not** evidence of exact-head Java 21/25 or genuine Ghidra PASS. GUI Review/Undo, independent review and integration remain outstanding; GA-08 stays PARTIAL. No original ECU411 or production project is involved.

### GA-08 — 2026-11-20: third-process Ghidra script compilation repair (PR #349)

At exact head `721dc79acc9d83dd63c840be302b8c11043e1ce7`, [Hardware Analysis extension run 44732492059](https://github.com/bogkom/GhidrAssist/actions/runs/44732492059) **FAILED** in the independent third-process postScript: Java compiler rejected a literal `\\n` sequence between boolean conditions in `GA08VerifyProductionApplyAfterRefusals.java` (line 47). This was a script compilation failure, not a demonstrated production Apply ownership violation. Replaced the literal escape with a real source newline and added a Java 21 source-contract regression to prevent this specific malformed continuation across GA-08 runtime scripts. Candidate `86bfea757e8d4df633be5b4cd68e419104c2e759` has no confirmed exact-head PASS. Require Java 21 source regression, Java 25 extension build and actual three-process synthetic Ghidra run, then GUI Review/Undo and review before integration. GA-08 remains PARTIAL; PR stays Draft.

### GA-08 — 2026-11-20: third-process collateral-memory refusal gate (PR #349)

The disposable CPU32 third-process witness now captures the complete memory-block count and the identity, name and size of the previously approved module before exercising production preflight/Apply refusal against each persisted user-owned block. Each refusal must leave both the global block inventory and the approved module unchanged, in addition to the directly targeted user block. The Java 21 source contract and Java 25 headless workflow require a distinct `GA08 THIRD PROCESS NO COLLATERAL MEMORY PASS` marker. Candidate implementation commits `ffb2092917bd277f1d99b46290d84edac67cf336`, `25506af6fd4ba492acc9e168db6560fbe659dfe8`, `8e47f808f4b73a9291ffc9b8b60e5e9c4e0e81f3`; these are **not** exact-head runtime evidence. Require Java 21 execution, Java 25 full build and genuine isolated Ghidra, GUI Review/Undo, independent review and integration. GA-08 remains PARTIAL. No production ECU411 or physical MCU used.


### GA-08 — 2026-11-20: peer user-memory nonmutation after persisted refusal (PR #349)

On the existing GA-08 branch, the independent third-process CPU32 production-JAR witness now checks **both** user-owned blocks after **each** rejected `HardwareApplyService.apply` request. This extends the prior target-only checks: a refusal against `GA08_USER_CONFLICT` must not silently alter `GA08_USER_EXACT`, and vice versa. Assertions cover block identity by address, name, exact geometry, initialized/mapped state and read/write/execute flags, in addition to existing approved-module and global block-count invariants. Source contract checks the new peer loop. Commits `50df7aed49c113a416ab09da56782f121752500f` and `5c92181dc0dade649be7a65ca6db5639420c8a93` are **candidate code**, not runtime PASS. Prior exact-head `8480ab7224b929ec4e40ab859d5774f7825fb6da` had [Hardware Analysis Actions 44788255013](https://github.com/bogkom/GhidrAssist/actions/runs/44788255013) SUCCESS, which cannot be transferred to the new head. Java 21 source gate, Java 25 full extension build, genuine three-process synthetic Ghidra, Swing Review/Undo, review and merge remain necessary. GA-08 PARTIAL; PR stays Draft. No ECU411 or production project touched.


### GA-08 — 2026-11-20: real-Ghidra negative CS ownership candidate (PR #349)

The third independent disposable CPU32 Ghidra process now constructs a synthetic `CS_WINDOW_*` proposal over the existing exact-size **user-owned** memory block, temporarily marks that block executable, and calls the production `HardwareApplyService.preflight` and `apply`. Both must refuse, the memory inventory and user block must remain unchanged, and permissions must be restored in `finally`. The Java 21 source contract and Java 25 genuine-Ghidra workflow require `GA08 CS EXECUTABLE USER OVERLAP REFUSAL PASS: preflight=1 apply=1 restored=1`. Candidate commits `e25b06a9`, `5c5e03a0`, `3e326df3` are **not** execution evidence. Exact-head Java 21/25, genuine headless run, GUI Review/Undo, review and merge remain outstanding. GA-08 PARTIAL; CSBAR source evidence does not establish physical decode or external wiring. No ECU411 or production Ghidra project touched.

### GA-08 — 2026-11-21: CS permission-matrix production witness (PR #349)

Expanded the independent third-process disposable CPU32 production-JAR test from executable-only CS overlap to three negative permission controls (executable, read-only, unreadable). For each case, the test invokes production `HardwareApplyService.preflight` and `apply`, requires both to refuse, checks memory-block count, the approved module and the peer user-owned block, and restores the target's original permissions in `finally`. The Java 21 source contract and Java 25 genuine-Ghidra Actions gate now require `GA08 CS USER PERMISSION OVERLAP REFUSAL PASS: executable=1 readonly=1 unreadable=1 restored=1`. Commits `00f9e332`, `f00d8eca`, `5d072fc8` are implementation evidence, **not** exact-head execution PASS. Still required: exact-SHA Java 21/25 and genuine headless result, Swing GUI Review/Undo, independent review and integration. GA-08 PARTIAL; CSBAR static evidence does not prove physical mapping. Synthetic only.

### GA-08 — 2026-11-21: CS refusal recovery and complete inventory restoration (PR #349)

The third independent disposable CPU32 process now snapshots the complete MEMORY inventory before the three negative CS permission controls, verifies restoration after **each** case, and then calls the production Apply service again for the previously approved module. Acceptance requires an unchanged inventory and an idempotent outcome (changed=0, skipped=1). This pairs the negative CS refusals with a positive recovery control; it does not establish physical CS decoding or GUI Undo. The Java 21 source contract and Java 25 genuine-Ghidra workflow require the distinct `GA08 CS REFUSAL RECOVERY PASS: idempotent=1 inventory=1` marker. Candidate commits `e66b71a3`, `6f2268e0`, `762d62b2` are not execution evidence. Previous exact-head `9dab9a886ed28559d57bbc7ea102a16fd020aa16` had Hardware Analysis extension SUCCESS ([run 44840495275](https://github.com/bogkom/GhidrAssist/actions/runs/44840495275)); this cannot be transferred to the candidate. Exact-head Java 21/25, genuine headless, Swing Review/Undo, review and merge remain required. GA-08 PARTIAL; synthetic only.

### GA-08 — 2026-11-21: CS fragment boundary and repeat-Apply naming (PR #349)

Production `HardwareApplyService` now refuses a purported existing CS fragment whose start/end extends outside the selected CS candidate, even when its name matches. Missing CS fragments use collision-free `_PART_N` names across repeated Apply calls rather than restarting at an occupied suffix. The independent third-process disposable CPU32 witness temporarily renames a user-owned block to a matching CS name while its extent exceeds the selected window; production preflight and Apply must both refuse without changing the memory inventory, and the fixture name is restored in `finally`. Java 21 source-contract and Java 25 genuine-Ghidra Actions require `GA08 CS OUTSIDE WINDOW REFUSAL PASS: preflight=1 apply=1 restored=1`. Candidate code is **not** exact-head execution evidence. Name matching by itself is not a cryptographic ownership proof; no physical CS mapping is asserted. Exact-SHA Java 21, Java 25, synthetic Ghidra, GUI Review/Undo, review and integration remain required; GA-08 PARTIAL. Synthetic only.

### GA-08 — 2026-11-21: TPURAM coverage is not ownership (PR #349)

Production preflight no longer treats a fully covered `TPURAM_2K_CANDIDATE` range as `ALREADY_PRESENT` solely because MEMORY blocks occupy every byte. It now reaches the existing ownership and permission checks and blocks foreign user-owned blocks. This prevents a false positive in Review and avoids treating speculative relocated TPURAM as an established module. The Java 21 source contract guards this branch. Candidate commits `4bc3a3f8` and `f874a6ff` are not runtime PASS. Required before integration: exact-head Java 21, Java 25 build and isolated Ghidra checks, Swing Review/Undo witness and independent review. GA-08 remains PARTIAL; no physical relocation is inferred.

- GA-08 checkpoint 2026-11-21: fourth-process CS persistence fix on PR #349: move persistence to `analyzeHeadless -process -commit` after the script transaction, rather than `currentProgram.save()` inside a running postScript; source contract now checks the commit boundary. This is an implementation checkpoint, **not** a verified runtime PASS. Require Java 21 source regression, Java 25 build, four-process genuine CPU32 evidence, GUI Review/Undo and independent review before integration. Static CSBAR evidence does not establish physical mapping.


### GA-08 — 2026-11-21: isolated postScript save boundary experiment (PR #349)

Exact previous SHA `9beabc491331e98fda48d43f4ad17bf98ac9eb7a` failed Hardware Analysis run [44912048780](https://github.com/bogkom/GhidrAssist/actions/runs/44912048780): Java 21 source contract, Java 25 build, and first three genuine disposable CPU32 processes passed, but fourth read-only reopen found no approved CS at 0x00E00000. The third-process in-memory positive marker is not durable evidence. Added a separate postScript `GA08PersistPositiveCs.java` to attempt an explicit save only after the production Apply witness has returned; CI requires its marker, then still requires the independent fourth-process reopen. This is an **unverified persistence experiment**, not a PASS; the Ghidra headless transaction boundary may reject explicit save. If so, inspect the new runtime error and replace the mechanism, not the fourth-process assertion. GUI Review/Undo, independent review, exact-head Java 21/25 and formal integration remain outstanding. GA-08 PARTIAL; synthetic fixture only.

- 2026-11-21 GA-08 persistence follow-up (PR #349): Actions run 44916880335 on head `531aae47827c3b79391fce69fd251ad9ea4e1282` failed **at Java 21 source-contract assertion**, before Java 25 or Ghidra execution; it is not a runtime persistence result. The workflow now requires the explicit-save witness, and the separate synthetic save script logs changed state and exception class/message while rethrowing errors. The independent read-only fourth-process reopen remains mandatory. Do not claim persisted CS, GUI Review/Undo, or formal GA-08 completion without successful evidence on the final head SHA.

### GA-08 — 2026-11-22: acceptance-branch push integration gate (PR #349)

The Hardware Analysis workflow now explicitly includes the active `work/ga08-atomic-apply-preflight-20261119` branch in `push.branches`, in addition to `pull_request`. Its existing synthetic Ghidra scripts and firmware-generator path filters remain enabled for both triggers. The Java 21 source-contract regression now asserts this branch and both synthetic input filters in the push section. Implementation commits `ada375aa` and `e3bc2151` are **not** execution evidence; require exact-head workflow results before assigning PASS. Previous head `7f7535040511d64f67d3e9b9dcfd3da165c74269` had Hardware Analysis SUCCESS (Actions 44991780352), while GA-18 package B failed (44991780524). GA-08 still PARTIAL: real isolated Swing Review/Undo, independent review, and merge are outstanding. No original ECU411, physical MCU, Wyse/Precision or Supervisor used.


### GA-08 — 2026-11-22: overlapping Review MEMORY selections (PR #349)

The production atomic Apply now refuses a batch containing two overlapping approved MEMORY candidates before the first block mutation. This includes identical ranges, containment and partial overlap, regardless of candidate names. The Java 21 source contract checks the fail-closed guard and its ordering before normal preflight. This is an **unverified implementation candidate**, not a Java 21/25, synthetic Ghidra or Swing GUI PASS. Runtime positive/negative acceptance, GUI Review/Undo, independent review and merge remain required. No physical CS decode or runtime MM is inferred.


### GA-08 — 2026-11-22: competing VBR Review hypotheses (PR #349)

Production atomic Apply now refuses two overlapping approved VBR_STRUCTURE rows before any mutation, independent of Review ordering. This is a static conflict guard only: neither VBR proposal is evidence of the active runtime VBR or ISR dispatch. The Java 21 source contract checks the fail-closed guard and its placement ahead of mutation. Implementation commits `fc17215d` and `eee36e9d` are **not** execution evidence. Required: exact-head Java 21 regression, Java 25 build, isolated synthetic Ghidra positive/negative runtime witnesses (including both approval orders), real Swing Review/Apply/Undo/Redo, independent review and merge. GA-08 remains PARTIAL; synthetic/isolated only.

### GA-08 — 2026-11-23: competing VBR runtime acceptance candidate (PR #349)

The genuine disposable CPU32 production-JAR witness now invokes Apply on duplicate, partially overlapping and contained VBR_STRUCTURE hypotheses in both Review orders (six negative controls), each with an earlier approved MEMORY row. Refusal must occur before mutation and preserve full memory inventory, initialized-byte SHA-256 and symbols. Java 21 source contract and Java 25 genuine Ghidra workflow require the marker `GA08 OVERLAPPING VBR RUNTIME REFUSAL PASS: cases=6`. This is candidate code, **not** exact-head runtime PASS. Static vector hypotheses are not evidence of active VBR/ISR. Require Java 21/25 and isolated Ghidra results at the final SHA, real Swing Review/Apply/Undo/Redo, independent review and integration; GA-08 remains PARTIAL.

### GA-08 — 2026-11-23: Review/Apply parity for malformed VBR geometry (PR #349)

Production `HardwareApplyService.preflight` now marks shortened, oversized or unaligned VBR_STRUCTURE rows `BLOCKED` in Review instead of allowing manual approval that Apply must later refuse. The production Apply transaction retains its independent geometry guard. The genuine disposable CPU32 production-JAR witness checks the preflight result for all four invalid geometries before invoking Apply and checking refusal, unchanged memory inventory, bytes and symbols. The Java 21 source contract asserts both halves. Commits `b92c38ad`, `620a5644`, `9145d27b` are candidate changes, **not** exact-head Java 21/25 or genuine Ghidra PASS. Still required: exact-head Actions including isolated Ghidra, real Swing Review/Apply/Undo/Redo, independent review and merge. GA-08 remains PARTIAL; no runtime VBR/ISR conclusion is drawn.

## POST-ACCEPTANCE CHECKPOINT — TPURAM control geometry-only evidence (2026-12-10)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint records a post-acceptance
GA-06/16 source-geometry extension only; it does not widen any runtime hardware
claim or Review/Apply authority.

- [PR #556](https://github.com/bogkom/GhidrAssist/pull/556), exact HEAD
  `c6e89532fa991d1805c59f41cc45375cafce15f5`, **43/43 pull-request
  workflows SUCCESS**, squash-merged as
  `a12cb924531af25f69c25621152223da247cccb1`. A canonical fail-closed
  `HardwareTpuRamGeometryEvidence` now validates exactly the three MC68332
  TPURAM control rows `TRAMMCR/TRAMTST/TRAMBAR` from Table D-3, printed D-16
  / physical PDF page 230. Hardware Analyze and focused RAG expose matching
  firmware references as **GEOMETRY ONLY**; no bitfields, reset values, active
  TPURAM base/test mode, execution, RAM contents or live TPURAM state are
  inferred. Generic CPU32 publishes an empty view. Real Ghidra 12.1.4
  CodeBrowser exercised isolated direct `MOVE.W` references to all three
  control addresses and verified focused `TRAMTST` RAG isolation.

## POST-ACCEPTANCE CHECKPOINT — geometry-only evidence partition (2026-12-10)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint tightens the post-acceptance
GA-06/16 reporting boundary only; it does not widen runtime hardware claims or
Review/Apply authority.

- [PR #558](https://github.com/bogkom/GhidrAssist/pull/558), exact HEAD
  `5c42d568d16f31d9e17e643e3423366496d8ded2`, **41/41 pull-request
  workflows SUCCESS**, squash-merged as
  `7f014fa6fe87a45fa5366cf48ee8e6a418738c8e`. Full Evidence now keeps
  TPURAM categories disjoint: `TRAMBAR` remains an initialization-register
  reference, while `TRAMMCR/TRAMTST` are counted as two additional
  geometry-only references. All three are excluded from the catch-all
  `Other MCU register references` count. Real Ghidra 12.1.4 verifies the
  header partition against independent site classification.
- [PR #559](https://github.com/bogkom/GhidrAssist/pull/559), exact HEAD
  `42180b04a4865673e4e2fc4960e84fe30dd43aa2`, **41/41 pull-request
  workflows SUCCESS**, squash-merged as
  `7c3a113073f70ca3c63237e942d3e360deb6f9d0`. TPU D-5/D-6, QSM D-4 and
  TPURAM `TRAMMCR/TRAMTST` geometry/reference observations remain visible
  in `scan.sites`, Full Evidence, focused RAG and register-name Review, but
  no longer feed unified startup/configuration evidence or function-role
  proposals. `TRAMBAR` is deliberately retained as the separately modeled
  initialization exception. The same shared filter protects function-role,
  Listing-startup and CFG/P-code-startup inputs. Real Ghidra 12.1.4 verifies
  geometry visibility plus startup isolation. Two initial workflow failures
  were external infrastructure only (APT could not locate `openbox`; Maven
  Central HTTP 429); only those failed jobs were rerun on the same HEAD and
  then passed.

- [PR #561](https://github.com/bogkom/GhidrAssist/pull/561), exact HEAD
  `e991337ea097aa38cdc33656c4b30a3ebe3c34fa`, **26/26 pull-request
  workflows SUCCESS**, squash-merged as
  `d4ab2745090b0cc7da8bec99cf15dc224bb18474`. Geometry-only TPURAM/TPU
  sources are explicitly excluded from function-role proposals; the reporting
  category can no longer promote address-geometry observations into inferred
  hardware-initialization roles.
- [PR #562](https://github.com/bogkom/GhidrAssist/pull/562), exact HEAD
  `cb8b743fa9d8b4f3faec8715fbd55fd82ab2f080`, **39/39 pull-request
  workflows SUCCESS**, squash-merged as
  `65c5b6ed9f43f9d3c12be68249488f619a48c0ab`. Three-part Overview counts
  now use the same geometry-only partition as Full Evidence, preventing
  divergent presentation totals.
- [PR #563](https://github.com/bogkom/GhidrAssist/pull/563), exact HEAD
  `bec7cf2e6070291aff98d047366499c544aa99eb`, **43/43 pull-request
  workflows SUCCESS**, squash-merged as
  `063113a39d7055f48fea61768ddbaef5a2ab3319`. Raw CSPAR0/1 source words
  are exposed as a separate shared chip-select pin-assignment category with
  source provenance only. They are not bitfield-decoded into active pin state
  and do not establish physical chip-select assertion or bus wiring.
- [PR #564](https://github.com/bogkom/GhidrAssist/pull/564), exact HEAD
  `00dd88041e71d76552a7e948da8c004ba9a8ba0a`, **44/44 pull-request
  workflows SUCCESS**, squash-merged as
  `332d23882f1c05286bdc52bfa4630b7d90264507`. Nine remaining auxiliary
  SIM Table D-2 rows are exposed only as explicit-device **GEOMETRY ONLY**
  evidence. Generic CPU32 publishes no MC68332 geometry interpretation.
  One first-attempt GA-02/03 workflow was blocked before compile/run by Maven
  Central HTTP 429; only that failed job was rerun on the same HEAD and then
  the full 44/44 set passed.
- [PR #565](https://github.com/bogkom/GhidrAssist/pull/565), exact HEAD
  `60994e7c7dfc8c9e010ef282deaebb4d0f0537bd`, **42/42 pull-request
  workflows SUCCESS**, squash-merged as
  `8d118f78c3ab95f04c3d44cd0400473a493ad93b`. A fail-closed production
  audit now requires every one of the 50 modeled MC68332 SIM rows to belong
  to exactly one evidence class: 37 initialization, 1 read-only status, 1
  watchdog-service, 2 CSPAR pin-assignment and 9 geometry-only. Gaps or
  overlaps abort the selected-device audit. Generic CPU32 publishes no
  MC68332 partition. Real Ghidra 12.1.4 verifies the same partition summary
  in Full Evidence. Earlier attempts exposed one standalone javac dependency
  omission and unrelated runner failures (APT/openbox, Maven 429); the final
  exact HEAD completed all 42 workflows successfully.

- [PR #567](https://github.com/bogkom/GhidrAssist/pull/567), exact HEAD
  `d59d716c8fdd29073eed296f4cec1815273e83a2`, **42/42 pull-request
  workflows SUCCESS**, squash-merged as
  `4c46a72dd5518e6f40eb0eaaef99c26d7f11441d`. The fail-closed
  partition is extended from SIM to the complete concrete MC68332 profile:
  all 237 modeled rows must classify exactly once as 38 initialization,
  1 read-only status, 1 watchdog-service, 2 CSPAR pin-assignment or 195
  geometry-only rows. Canonical SIM/TPURAM/QSM/TPU geometry guards are
  revalidated before the device-wide partition is published; generic CPU32
  publishes no MC68332 device partition. Three initial real-Ghidra jobs
  failed before compilation because Maven Central returned HTTP 429; only
  those failed jobs were rerun on the same HEAD and all three passed, giving
  the final 42/42 exact-head result.
- [PR #568](https://github.com/bogkom/GhidrAssist/pull/568), exact HEAD
  `024fe85fff97ee51968a3ea0669656d5fe78f18a`, **4/4 pull-request
  workflows SUCCESS**, squash-merged as
  `04a7d24171873642200d925bae2d7ab3c6bffa7c`. The combined
  GA-02/03 + GA-12 real-Ghidra branch/checkpoint workflow is migrated from
  raw `gradlew buildExtension` to the existing pinned network policy and
  bounded dependency-HTTP-429 retry helper. The GA-17 source contract now
  freezes 12 migrated genuine-Ghidra workflows. Retry remains fail-closed:
  only explicit dependency-resolution 429 failures are retried; compile,
  test, configuration and integrity failures remain immediate failures.
  The same pinned Ghidra 12.1.4 archive SHA-256, Java 25, isolated root,
  real branch-cache integration and artifact assertions remain unchanged.

**Scope/limits:** geometry/service/status/CSPAR partition rows remain static
source and presentation provenance. They do not establish peripheral register
values, queue/parameter contents, active TPU/QSM/TPURAM/SIM state, instruction
execution, active MM, physical CS/pin behavior or successful watchdog service.
The raw source-only configuration CSV remains `NEVER_AUTO_APPLY`; the stronger
startup/configuration view excludes protocol/geometry evidence.

## POST-ACCEPTANCE CHECKPOINT — GA-17 bounded dependency retry + complete register-name RAG (2026-12-11)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint records CI reliability
hardening and focused retrieval completeness only; it does not widen runtime
hardware claims or Review/Apply authority.

- PR #570, exact HEAD `8223f4f7476ed3f0e7638e8308ac251f217e91bf`,
  **8/8 pull-request workflows SUCCESS**, squash-merged as
  `ff5044f9e60213c2561959b3cded9fb2d599a31e`. Five more genuine-Ghidra
  extension builds use the bounded dependency-HTTP-429 retry helper.
- PR #571, exact HEAD `755effeba34e761455b5741d31c81e52178893db`,
  **12/12 SUCCESS**, squash-merged as
  `de6b6fd08c20f482183423df9aecf89a0de92ec8`. Ten additional genuine-Ghidra
  builds were migrated to the same pinned retry policy.
- PR #572, exact HEAD `98815b725aa44b9f2c20f2ae52792496276965ca`,
  **6/6 SUCCESS**, squash-merged as
  `d9bb52d206691b1cf6a1b4eff38aec7fb7916697`. Four core extension/GUI
  builds now share the bounded 429 policy.
- PR #573, exact HEAD `50f2a124337a2afbbdf93389c089ec23761748e4`,
  **7/7 SUCCESS**, squash-merged as
  `b8d0eefd8edd3b535f63dc1b620882a71b9a8d27`. Persistence/package/release
  extension builds were migrated without weakening non-network failures.
- PR #574, exact HEAD `310a9f1a40bb66512a5ab753ef4f7bb4af7312e1`,
  **8/8 SUCCESS**, squash-merged as
  `dd149e17d7d1dc95b829127759ac45c9fd8d9d54`. GA-17 now dynamically
  audits every extension-build workflow for the pinned helper rather than
  freezing a manually maintained workflow count.
- PR #575, exact HEAD `359025e12ec3712580c7aff87b2b3baa68045e07`,
  **44/44 SUCCESS**, squash-merged as
  `44f66c99d402ccf191547bcf18d440985fc357a8`. The helper now retries only
  a pure dependency-resolution HTTP 429 class and fails closed if any mixed
  compile/test/configuration/integrity error accompanies the 429 evidence.
- PR #576, exact HEAD `13f1856a640c394595255542493fdc3057da6a3f`,
  **33/33 SUCCESS**, squash-merged as
  `56769be00640a188176a53e9cd7fa29b9f06b9aa`. Focused Hardware RAG no
  longer requires a separate `TPU`/`QSM` keyword when the query already names
  a modeled peripheral register. A dependency-free audit now requires all
  **237/237 MC68332 profile rows** to enter the exact `COMPLETE REPORT SCAN`
  path from `#hardware <register-name>`. Real Ghidra 12.1.4 adds CFSR0 and
  direct CR15 checks. One GA-11 build initially exhausted its bounded retry
  budget on Maven Central HTTP 429 before compilation; only that failed job
  was rerun on the same HEAD and then passed full build + real Ghidra.

**Scope/limits:** the retry work changes runner behavior only and never turns
a non-429 code failure into PASS. The RAG work changes retrieval only; TPU/QSM
rows remain geometry/static-source evidence with runtime peripheral state
UNKNOWN. No new firmware writes, active TPU/QSM state, MM/CS state, ISR
execution or physical pin behavior is inferred.

## POST-ACCEPTANCE CHECKPOINT — SWSR source-order + bounded CFG refinement (2026-12-11)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint strengthens static
MC68332 watchdog-service evidence only; it does not widen runtime hardware
claims or Review/Apply authority.

- [PR #582](https://github.com/bogkom/GhidrAssist/pull/582), exact HEAD
  `c133d1d07515efcbcfbe41081be5cf1b626dca96`, **70/70 pull-request
  workflows SUCCESS**, squash-merged as
  `54ca0e9849eb33ac90d513850d1cce13c7b4afac`. Existing same-function
  SWSR `$55->$AA` source-order candidates now receive a second, bounded
  intraprocedural CFG classification through a dedicated structured channel:
  `MAY_55_PRECEDE_AA`, `MAY_BOTH_DIRECTIONS_IN_CYCLE`,
  `NO_55_TO_AA_PATH_IN_MODELED_CFG` or `UNKNOWN_CFG`. SWSR relations do
  not enter startup/configuration evidence, the source-only configuration CSV,
  function-role proposals or Review/Apply. Missing/stale relations, graph
  gaps, unknown control flow and search limits never default positive.
  The real Ghidra 12.1.4 fixture verifies the existing
  `55 -> NOP -> AA` source function as one bounded
  `MAY_55_PRECEDE_AA` candidate while the reversed `AA->$55` function
  remains outside source-order candidate semantics. Two unrelated genuine
  Ghidra jobs initially exhausted all four bounded dependency-resolution
  retries on Maven Central HTTP 429 before compilation; only those failed jobs
  were rerun on this same HEAD, and both then passed full build + real Ghidra,
  giving the final 70/70 exact-head result.

**Scope/limits:** even a bounded CFG MAY path is only static reachability in the
modeled function. It does not prove path feasibility, instruction execution,
SWE=1, timeout timing, successful watchdog service, reset avoidance or live
hardware state.

## POST-ACCEPTANCE CHECKPOINT — GA-14 exact 8-bit register-source comparison (2026-12-11)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint extends detached GA-14
comparison to exact, already-modeled 8-bit MC68332 initialization sources
without widening startup/reset state or runtime hardware claims.

- [PR #586](https://github.com/bogkom/GhidrAssist/pull/586), exact final HEAD
  `960ad995f24560ee82288e61b4efbea25be757f7`, **76/76 pull-request
  workflows SUCCESS**, squash-merged as
  `dd967e28e8f5a9697520ea0f93986da821f4c17f`.
  `HardwareStartupEvidenceMerge` now distinguishes exact
  `FULL_BYTE_LITERAL_CANDIDATE` from the existing full-word class. GA-14
  detached snapshots may compare both exact classes, while
  `HardwareStartupConfig.Row.forStartup()` still forwards a literal only for
  `FULL_WORD_LITERAL_CANDIDATE`; byte sources therefore do not become
  RESET/startup configuration state. Production Analyze -> detached snapshot
  -> comparison is exercised in real Ghidra 12.1.4 with differing SYPCR and
  PORTF0 bytes in two Programs, alongside the existing SIMCR/CS/VBR evidence.
  The first exact-head matrix exposed a real harness compile omission
  (missing `HardwareStartupEvidenceMerge` import); the final HEAD includes
  that fix. One later unrelated GA-02/03 job exhausted four bounded
  dependency-resolution retries on Maven Central HTTP 429 before compilation;
  only that failed job was rerun on the same HEAD and then passed full build
  plus isolated real Ghidra, yielding the final 76/76 result.

**Scope/limits:** an exact changed byte is a static candidate-source difference
only. It does not prove execution, write-once acceptance, watchdog state,
physical pin direction/logic, bus-control assertion, IRQ/MODCLK state or any
live hardware behavior. Portable comparison remains read-only and
Review/Apply authority is unchanged.

### Detached snapshot identity/validation hardening

- [PR #588](https://github.com/bogkom/GhidrAssist/pull/588), exact final HEAD
  `141dc091e02656530003726bb08deea20419e99a`, **27/27 pull-request
  workflows SUCCESS**, squash-merged as
  `72d716bb16089a689d44a6c0ba57af1e2abfd3f7`. Known MC68332 detached
  register rows must use a canonical MM0/MM1 alias and their literal must fit
  the profile width; legacy/unmodeled labels remain conservative.
- [PR #589](https://github.com/bogkom/GhidrAssist/pull/589), exact final HEAD
  `811cf913a32df4d84f45561ed25a7af672ca6b32`, **26/26 pull-request
  workflows SUCCESS**, squash-merged as
  `9c9d853b583a38600c45d2d211db4939e4770fa6`. Explicit MC68332 snapshots
  are bound to canonical Ghidra language `68000:BE:32:CPU32`; two re-signed
  snapshots cannot agree on an unrelated processor language and still enter
  the model-specific comparator.
- [PR #590](https://github.com/bogkom/GhidrAssist/pull/590), exact final HEAD
  `17ebdfb4d914e32dfa2da077b2240aaf28bd3c5c`, **26/26 pull-request
  workflows SUCCESS**, squash-merged as
  `12b77250a525af65718b25b22a020d6cf4c106f5`. Known register labels are
  canonicalized case-insensitively through the selected profile before
  duplicate detection and comparison; unknown legacy labels retain their
  original text.
- [PR #591](https://github.com/bogkom/GhidrAssist/pull/591), exact final HEAD
  `7845daed0c7c5efde4755f9bbc03d1e2adf7a96d`, **26/26 pull-request
  workflows SUCCESS**, squash-merged as
  `506467d16ba4bd3b70d233dc3e2123066bc97fc6`. Unmodeled legacy register
  literals remain portable and comparable but can no longer produce
  `EXACT_CANDIDATE_CHANGE`; differing clean literals are explicitly
  `AMBIGUOUS_SOURCE_CHANGE` and rendered as `UNMODELED_REGISTER`.
  The first exact-head source-safe regression exposed an outdated stress-test
  expectation that 300 fabricated legacy names were exact; the final HEAD
  correctly requires all 300 to remain ambiguous while preserving the bounded
  256-row display plus explicit omission count.

**Scope/limits:** these checks strengthen detached evidence identity and
classification only. Snapshot SHA-256 remains transport integrity rather than
authorship proof; no source candidate is promoted to runtime execution, active
MM/VBR/CS state, external wiring, or Review/Apply authority.

## POST-ACCEPTANCE CHECKPOINT — GA-14 detached register semantics and source-width fence (2026-12-11)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint tightens detached GA-14
source classification only; it does not widen runtime hardware claims or
Review/Apply authority.

- [PR #593](https://github.com/bogkom/GhidrAssist/pull/593), exact HEAD
  `d7fc86d4a8a7e2e043d67a36601f3f091ea7dc1f`, **37/37 pull-request
  workflows SUCCESS**, squash-merged as
  `76a3281f103ced935342887a2a621d22eb99a9aa`. Register delta kinds are
  now width-neutral and source-honest: canonical modeled MC68332 sources use
  `PERIPHERAL_REGISTER`, while detached legacy/unmodeled rows use
  `UNMODELED_REGISTER_SOURCE`. Chip-select and VBR kinds remain distinct;
  the portable snapshot format is unchanged.
- [PR #594](https://github.com/bogkom/GhidrAssist/pull/594), exact final HEAD
  `a16effa954d5719425e7c6249f4d579a3dbafb9f`, **27/27 pull-request
  workflows SUCCESS**, squash-merged as
  `f0ddec3214f993adb13ca991e22eb473cb573b54`. The live
  Analyze-to-detached-snapshot adapter now requires a complete literal source
  to match the canonical MC68332 register width before it may remain an exact
  candidate. A wrong-width source (for example a word write whose numeric
  value fits the byte-wide SYPCR) is preserved as visible source evidence but
  marked uncertain, so it cannot produce `EXACT_CANDIDATE_CHANGE`.
  Unmodeled legacy labels retain source literals and remain ambiguous. The
  initial pure-Java regression contained one incorrect assumption that the
  current MC68332 profile had a modeled 32-bit register; the test was corrected
  to the actual 8/16-bit profile. On the final HEAD, three unrelated
  genuine-Ghidra jobs initially exhausted bounded Maven Central HTTP-429
  retries before compilation; only those failed jobs were rerun on the same
  SHA and all passed.

- [PR #596](https://github.com/bogkom/GhidrAssist/pull/596), exact HEAD
  `c5736b63a8fefd5a6701407cef309dcf69d7d01f`, **27/27 pull-request
  workflows SUCCESS**, squash-merged as
  `a4eb4ac68cdf394143252ee6fbea023e488c0b65`. Known MC68332
  register comparison now uses one canonical register identity across the
  documented MM0/MM1 aliases while retaining the observed address set as
  source evidence. A left-MM0/right-MM1 change is one
  `AMBIGUOUS_SOURCE_CHANGE`, not misleading left/right-only rows; exact
  changes require the same single alias on both sides. A single function/PC
  cannot fabricate two exact destinations for one modeled register by listing
  both aliases. Unmodeled legacy rows keep name+address identity.
- [PR #597](https://github.com/bogkom/GhidrAssist/pull/597), exact HEAD
  `5871547ad841cf16aa64f6fdb8a80222a8b8c1a5`, **27/27 pull-request
  workflows SUCCESS**, squash-merged as
  `af1b7fb3201f7931ea5ef159a818713c7b9f5128`. Source-scoped
  chip-select contexts now require the same retained SIM MM0/MM1 base before
  any decoded CS-window delta can be exact. Identical words at different
  SIM bases are one ambiguous source-context change; differing words across a
  base change also remain ambiguous. Two unrelated genuine-Ghidra jobs
  initially exhausted the bounded Maven Central HTTP-429 retry budget before
  compilation; only those failed workflows were rerun on the same HEAD and
  both then passed full build and real Ghidra.

**Scope/limits:** width/name/address and alias agreement strengthen static source
identity only. They do not prove execution, write acceptance, active SIMCR/MM,
watchdog state, physical pin state, VBR/ISR state, chip-select wiring or any
live hardware behavior. Snapshot checksum remains transport integrity rather
than authorship proof.

## POST-ACCEPTANCE CHECKPOINT — GA-14 source multiplicity and CPU32 provenance fences (2026-12-12)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint tightens detached GA-14
source identity and exactness only; it does not widen runtime hardware claims
or Review/Apply authority.

- [PR #599](https://github.com/bogkom/GhidrAssist/pull/599), exact final HEAD
  `da79f1fb2653bf2b376981a727e17ce9f4b018df`, **37/37 pull-request
  workflows SUCCESS**, squash-merged as
  `33b4596b15f171740a56a9d20756bd5bae1f1b0e`. Exact modeled-register
  and VBR candidate changes now require exactly one retained non-uncertain
  source on each firmware side. Multiple independent source PCs carrying the
  same literal/base remain visible but produce `AMBIGUOUS_SOURCE_CHANGE`
  when the compared candidate differs. The real two-Program Ghidra 12.1.4
  fixture exposed a previously over-strong harness assumption: its left image
  legitimately retained multiple SIMCR sources, so the harness now verifies
  actual retained-source counts and exact-vs-ambiguous classification instead
  of assuming exactness. Three unrelated broad workflows initially exhausted
  Maven Central HTTP-429 retries before compilation; only those failed runs
  were rerun on this same HEAD and all passed.
- [PR #600](https://github.com/bogkom/GhidrAssist/pull/600), exact final HEAD
  `136a3c2fa90e2f96bec9807f6b666e6191c0d2c1`, **26/26 pull-request
  workflows SUCCESS**, squash-merged as
  `e2e418fda05eee4130dd559f0355c0adf16cd81d`. Detached MC68332
  register, VBR and chip-select source identities now require even CPU32
  function-entry and instruction-PC addresses. Re-signed portable REG/VBR/CS
  rows with recomputed checksums cannot fabricate odd CPU32 source locations.
  The fence deliberately does not require peripheral/MMIO addresses to be
  even, preserving legitimate byte-wide odd addresses such as SYPCR and Port
  E/F. The first source-safe run exposed only a test-fixture mistake in the
  expected canonical chip-select map ordering; the final exact HEAD corrected
  the test and completed source-safe, full extension and real two-Program
  Ghidra 12.1.4 validation.

- [PR #602](https://github.com/bogkom/GhidrAssist/pull/602), exact final HEAD
  `879d5d05abb545ee562691efe036fae039d67543`, **26/26 pull-request
  workflows SUCCESS**, squash-merged as
  `65a1bc7950269a581444862b86ed6f0f5c34082f`. Register/VBR semantic
  equality now includes retained source multiplicity. A one-source snapshot
  compared with two independent same-value source PCs is no longer silently
  treated as unchanged; it produces one `AMBIGUOUS_SOURCE_CHANGE` with
  actual left/right counts. One unrelated package-A build initially exhausted
  Maven Central HTTP-429 retries before compilation; only that workflow was
  rerun on the same HEAD and passed.
- [PR #603](https://github.com/bogkom/GhidrAssist/pull/603), exact final HEAD
  `621c9224d4e9d650e3b249704b90b91d29ad1dd1`, **26/26 pull-request
  workflows SUCCESS**, squash-merged as
  `72fb5f23c929fb9fcb468b7c6df9985216ab3b19`. Register and VBR
  inventory incompleteness now takes precedence over observed equality.
  Identical retained values cannot hide an incomplete bounded source scan, and
  an empty incomplete register inventory emits an explicit
  `SOURCE_INVENTORY_STATUS / REGISTER_SOURCE_INVENTORY` UNKNOWN row instead
  of “no candidate configuration delta”. Several broad workflows were blocked
  only by Maven Central HTTP-429 before compilation; each failed run was
  selectively retried on this unchanged HEAD and all passed, including real
  two-Program Ghidra 12.1.4.
- [PR #604](https://github.com/bogkom/GhidrAssist/pull/604), exact final HEAD
  `72c077e11a6f397d8c5777729bf50e2bfc394e18`, **26/26 pull-request
  workflows SUCCESS**, squash-merged as
  `6de6272769fe0f4af8aa794fb00a328d12ba78af`. Detached register rows
  now reject a literal paired with `write=false`, and VBR rows with an
  unknown table base require `uncertain=true`, matching the production
  extraction path. Re-signed portable rows with recomputed checksums are
  rejected for both contradictions. Reference-only register rows without a
  literal and uncertain writes without a literal remain valid. One broad
  ambiguity-gate build exhausted Maven Central HTTP-429 retries before
  compilation; its selective rerun on the same SHA completed successfully.

- [PR #606](https://github.com/bogkom/GhidrAssist/pull/606), exact HEAD
  `844bca419d862a1f355785a2bec4f91d797a43fb`, **26/26 pull-request
  workflows SUCCESS**, squash-merged as
  `ed19cb3a874b0d1946ede38c50d6c3c6dcde17de`. Detached register
  equality now preserves write/reference counts and uncertain-source counts;
  VBR equality preserves uncertain and unknown-base source counts. Moving from
  a reference-only row to an unknown write, or changing the aggregate quality
  composition without changing the retained value set, remains a visible
  `AMBIGUOUS_SOURCE_CHANGE`.
- [PR #608](https://github.com/bogkom/GhidrAssist/pull/608), exact HEAD
  `a1e29c86367ae4226bee56f2816a464d8b01ee4f`, **27/27 pull-request
  workflows SUCCESS**, squash-merged as
  `00b860884829d2f23ef95bd5910fe3e195514c7b`. Equality now also
  preserves quality **per retained value**: register literal and VBR-base
  multiplicity plus uncertainty ownership cannot move between candidates while
  leaving the same global counters/value set and disappearing as equality.
  Adversarial regressions cover `A,A,B` versus `A,B,B` and uncertainty
  moving from A to B for both registers and VBR. One unrelated bounded
  indirect-JSR workflow exhausted all four Maven Central HTTP-429 retries
  before compilation; only that failed workflow was rerun on the same HEAD and
  then passed full build plus real Ghidra 12.1.4.
- [PR #609](https://github.com/bogkom/GhidrAssist/pull/609), exact HEAD
  `91dc0af0fabe4a43ebfa8c3e524ae760999780f3`, **26/26 pull-request
  workflows SUCCESS**, squash-merged as
  `6ffdaeabcf9dc18fcda0ad84dfb61f2dab9b54b1`. The public comparison
  `Report` receipt is now self-consistent: its same-SHA flag must match the
  retained snapshots, classification totals must equal displayed plus omitted
  deltas, and nonzero omission is allowed only behind a full bounded display
  page. This was reconstructed on current master after the pre-#608 branch
  (#607) conflicted; #607 remains closed without merge.

- [PR #611](https://github.com/bogkom/GhidrAssist/pull/611), exact HEAD
  `c171a9a309775c7ed1d6783a20a7b99682256577`, **27/27 pull-request
  workflows SUCCESS**, squash-merged as
  `99707a258d1959329fac63a5eaf8bf61f8f19f91`. The live
  `HardwareChipSelectSourceEvidence.Source` now requires even CPU32
  function-entry and instruction-PC identities, matching the detached
  `ChipSelectContext` fence from #600 instead of accepting an impossible
  live source and failing only during later snapshot conversion. The final
  broad branch-return workflow initially exhausted Maven Central HTTP-429
  retries before compilation; only that failed workflow was rerun on the same
  HEAD and then passed full build plus real Ghidra 12.1.4.
- [PR #612](https://github.com/bogkom/GhidrAssist/pull/612), exact HEAD
  `05e8cd7d1f404cb70c9d15f6435b62658e4be937`, **28/28 pull-request
  workflows SUCCESS**, squash-merged as
  `6749ec0e0c0d5f965d40d7ce82581b1ef2320a14`. Live register
  `Observation` receipts now require even CPU32 function/PC identities with
  PC at-or-after the function entry and reject literals on reference-only
  observations. Public reconciled `Row` receipts validate source presence
  and the consistency of status/write/width/literal/uncertainty fields, so a
  caller cannot bypass live-source validation by manually constructing a
  contradictory row. Source-safe GA-14, full extension build and real
  two-Program Ghidra 12.1.4 all passed on the exact HEAD.

**Scope/limits:** aligned/consistent source receipts, per-value source-quality
composition and complete bounded inventories still do not prove execution,
write acceptance, active SIMCR/MM, active VBR/ISR state, physical chip-select
wiring or hardware behavior. Cross-version function/PC equality is still not
required, so code relocation remains allowed. Portable snapshot checksums
remain transport-integrity evidence rather than authorship proof.

## POST-ACCEPTANCE CHECKPOINT — GA-14 comparison receipts and portable FileIO fences (2026-12-12)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint hardens the detached
comparison receipt and the local `.ghfs` transport boundary; it does not widen
runtime hardware claims or Review/Apply authority.

- [PR #614](https://github.com/bogkom/GhidrAssist/pull/614), exact HEAD
  `9644cd0f6a7c1adea2f4e8d9d0c8fc67a2cf2746`, **27/27 pull-request
  workflows SUCCESS**, squash-merged as
  `8a861575d3841b197a77d619e08b3da535c5e831`. Public
  `HardwareFirmwareComparison.Delta` receipts now require source counts that
  agree with their classification: exact/ambiguous deltas retain sources on
  both sides, source-only states retain exactly the claimed side, and the
  synthetic source-inventory status channel is restricted to its canonical
  UNKNOWN receipt. Unmodeled register sources cannot fabricate an exact change.
- [PR #615](https://github.com/bogkom/GhidrAssist/pull/615), exact HEAD
  `876ec52fbbd9dcf4ac13a7a9ccfdeedb5e10e0f5`, **27/27 pull-request
  workflows SUCCESS**, squash-merged as
  `bea4f81d6c48d1a2fa9d2c9df0a0770e1b2abc31`. Offline `.ghfs`
  reads now use no-follow attributes plus one bounded no-follow channel and
  revalidate provider file identity, size and modification time after the
  read. Symlinks/directories and path replacement fail closed; an ordinary
  hard link to the same regular inode remains valid. Three unrelated broad
  workflows initially exhausted bounded Maven Central HTTP-429 retries before
  compilation; only those failed runs were rerun on this unchanged HEAD and
  all passed.
- [PR #616](https://github.com/bogkom/GhidrAssist/pull/616), exact HEAD
  `7d6ee91d6f80978b2dbdabb74bd13a8f17a54a7b`, **27/27 pull-request
  workflows SUCCESS**, squash-merged as
  `9ecd93c761dc34fa2a219f431df42adb74dc7e66`. Public FileIO result
  types remain readable but their constructors are private, so callers cannot
  fabricate a transport SHA/byte-count `Loaded` receipt or a comparison
  `Pair` without executing the bounded FileIO path. The full extension build
  initially exhausted Maven Central HTTP-429 retries; only that failed workflow
  was rerun on the same HEAD and then passed.
- [PR #617](https://github.com/bogkom/GhidrAssist/pull/617), exact final HEAD
  `2f00a9b289ac3219adda457b05ef10de192076d8`, **42/42 pull-request
  workflows SUCCESS**, squash-merged as
  `344e90df2e98922404bf9585113e349e9fb8fe20`. Portable snapshot
  export no longer truncates/writes the final pathname directly. Canonical
  bytes are written to a same-directory temporary inode and forced before
  publication; a new destination uses exclusive hard-link publication, while
  an explicitly confirmed replacement requires a regular non-symlink target
  and an atomic replace move. Final-component and final-parent symlinks are
  refused, and the published artifact is reopened through the hardened loader
  to bind its byte count/SHA receipt to the exact encoded bytes. The broad
  matrix exposed one stale CSV regression fixture whose synthetic CPU32 PC was
  odd (`0x2BDF`); the final HEAD corrects it to the legal even `0x2BE0`.
  One unrelated ambiguity-gate build exhausted bounded Maven HTTP-429 retries;
  its selective rerun on this same HEAD passed full build and real Ghidra
  12.1.4.

- [PR #619](https://github.com/bogkom/GhidrAssist/pull/619), exact HEAD
  `c2c6b6958786a22bc0ea3edec1ead1ea2ae6fec7`, **43/43 pull-request
  workflows SUCCESS**, squash-merged as
  `c0a40c74b0c5a1a1f8a6863f2f791629d52b1e5f`. The shared isolated
  Gradle build helper now allows a fifth attempt only for strictly classified
  dependency-resolution HTTP-429 failures, adds deterministic per-run retry
  jitter and a bounded pull-request startup stagger to reduce synchronized
  Maven Central bursts. Compiler/test/config/auth/TLS and mixed failures still
  stop after the first invocation. One GA-13 extension build exhausted all
  five attempts with pure Maven 429; only that failed job was rerun on this
  unchanged HEAD and then passed, while the Java21 codec regression had
  already passed.
- [PR #620](https://github.com/bogkom/GhidrAssist/pull/620), exact final HEAD
  `7497d1e220710bea773efa5418ad6046e8909570`, **27/27 pull-request
  workflows SUCCESS**, squash-merged as
  `4ee4b5929db587dc857ff766b3036cd852c40e49`. Portable snapshot export
  now binds the named parent directory to stable no-follow identity
  (`fileKey + creationTime`) across temp write, publication and receipt
  reload. Cleanup removes temp/final entries only when the current regular
  file still matches the publication identity (`fileKey + creationTime +
  size`), avoiding the false assumption that inode/fileKey values cannot be
  reused immediately after deletion. A deterministic Java21 regression
  renames/replaces the parent path and also reproduces inode reuse before
  verifying that foreign replacement content is preserved. The final exact
  HEAD passed the source-safe GA-14 model, full Java25/Ghidra 12.1.4 extension
  build and real two-Program comparison. Earlier candidate heads exposed two
  test/refactor defects (reusable fileKey-only cleanup and incomplete helper
  call-site updates); neither candidate was merged.

- [PR #622](https://github.com/bogkom/GhidrAssist/pull/622), exact HEAD
  `7d46616fb31a3539993d95298834285d058f0446`, **26/26 pull-request
  workflows SUCCESS**, squash-merged as
  `840493b7fb744162ea8917daf37e538ae7da85d3`. Hardened offline
  `.ghfs` reads now bind the bounded no-follow read to
  `fileKey + creationTime + size + lastModifiedTime` rather than
  `fileKey + size + lastModifiedTime` alone, aligning consume-side identity
  with the inode/fileKey-reuse lesson already enforced on export cleanup.
  A deterministic Java regression proves that creation-time mismatch fails
  closed even when the remaining identity fields agree. One unrelated
  GA-02/03 real-Ghidra job exhausted all five bounded Maven Central HTTP-429
  retries before compilation; only that failed job was rerun on the same SHA
  and then passed, yielding final 26/26 exact-head CI.
- [PR #623](https://github.com/bogkom/GhidrAssist/pull/623), exact HEAD
  `3ae8d5b6eae021b0ba1710b414a9aaed2766c4af`, **26/26 pull-request
  workflows SUCCESS**, squash-merged as
  `b0cddd3dfee7189f4f3c51f9f4513c64a7533e1f`. The public
  `HardwareFirmwareComparison.Report` remains readable through the same
  accessors/render contract but can now be constructed only inside the
  comparator. Callers can no longer wrap arbitrary manually created deltas in
  a self-consistent-looking report whose counters happen to add up but whose
  rows do not derive from the retained left/right snapshots. The source-safe
  GA-14 regression, full extension build and real two-Program Ghidra 12.1.4
  comparison all passed on the exact HEAD.

- [PR #625](https://github.com/bogkom/GhidrAssist/pull/625), exact HEAD
  `823cccf94b64daf3b0099706e2981479b51866a9`, **27/27 pull-request
  workflows SUCCESS**, squash-merged as
  `ac33d0789a6247130d7f1342ca21970c87ec72fa`. The detached
  `HardwareFirmwareComparison.Snapshot` remains a public immutable read
  surface but no longer has any public constructor. Live snapshots are sealed
  only through the Hardware snapshot factory and canonical portable snapshots
  through the package-internal construction path used by the codec. External
  callers cannot wrap arbitrary hand-built register/VBR/chip-select rows in a
  self-consistent-looking Snapshot and pass that receipt directly to the
  comparator. Source-safe GA-14, the full Java25/Ghidra 12.1.4 extension build
  and real two-Program comparison all passed on the exact HEAD.
- [PR #626](https://github.com/bogkom/GhidrAssist/pull/626), exact HEAD
  `c80e10b624688c0986b9542351abee8ad8b5a30b`, **27/27 pull-request
  workflows SUCCESS**, squash-merged as
  `02b0461a3a124c2e634e462b1ebe06e448006e91`. Portable
  `HardwareFirmwareSnapshotCodec.decode(String)` is now package-private.
  Production offline imports must pass through hardened
  `HardwareFirmwareSnapshotFileIO`, which binds canonical bytes to one
  bounded no-follow read and stable file identity before the codec reconstructs
  the sealed Snapshot. Public encoding remains available for UI export.

- [PR #628](https://github.com/bogkom/GhidrAssist/pull/628), exact HEAD
  `cc192848c5a1ca2dde3214d2faf80a71c9b9e9df`, **26/26 pull-request
  workflows SUCCESS**, squash-merged as
  `6d0fc49cf6f2de2340a20ffb088650ec15d92e6c`. Public
  `HardwareFirmwareSnapshotFileIO.load/loadDetailed/compare` now require the
  privacy-preserving v2 transport before package-private decode. Canonical v1
  remains available only inside the codec for controlled migration and
  immediate re-export; it can no longer reintroduce its historical local
  Ghidra Program/project path into a public portable comparison report. The
  regression constructs a genuine canonical v1, proves internal migration
  decode still works, and proves public FileIO/compare refuse it. Three
  unrelated broad real-Ghidra workflows initially exhausted all five bounded
  Maven Central HTTP-429 attempts before compilation; only those failed runs
  were selectively rerun on this unchanged HEAD and all then passed full
  build/integration.

**Scope/limits:** these checks strengthen report/snapshot construction integrity and
local snapshot byte/path identity only. SHA-256 remains transport integrity
rather than authorship proof. The export parent fence detects pathname identity
replacement but does not claim portable POSIX dir-fd anchoring. No source
receipt proves execution, accepted writes, active SIMCR/MM, VBR/ISR state,
chip-select wiring, physical pin state or live hardware behavior, and no new
path bypasses Review/Apply/Undo authorization.

## POST-ACCEPTANCE CHECKPOINT — GA-14 same-executable exactness fence (2026-12-12)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint tightens detached GA-14
classification only; it does not widen runtime hardware claims or Review/Apply
authority.

- [PR #630](https://github.com/bogkom/GhidrAssist/pull/630), exact final HEAD
  `f6e96c66244bb6c6d2910df6de1feacd97142a15`, **26/26 pull-request
  workflows SUCCESS**, squash-merged as
  `eeed08af285a279ac4fe1bc18d57fc818850f5db`. When both sealed
  snapshots carry the same original executable SHA-256, any register, VBR or
  chip-select delta that would otherwise qualify as
  `EXACT_CANDIDATE_CHANGE` is now downgraded to
  `AMBIGUOUS_SOURCE_CHANGE`. Same-SHA evidence can differ because Ghidra
  analysis/project state differs; it is therefore not an exact firmware
  candidate change. Source-only and incomplete-source classifications keep
  their more specific states. Regressions cover all three exact-capable delta
  classes and the rendered report explains the distinction. One unrelated
  real-Ghidra workflow exhausted all five bounded Maven Central HTTP-429
  attempts before compilation; only that failed workflow was rerun on this
  unchanged HEAD and then passed full build/integration.

- [PR #632](https://github.com/bogkom/GhidrAssist/pull/632), exact HEAD
  `73549690a99f5cd5b1a2c3a375bacb8a45c76b8c`, **26/26 pull-request
  workflows SUCCESS**, squash-merged as
  `64f170dcda81f1cea33a55260478fc1257019dd9`. Sealed `Snapshot`
  receipts now implement value-based `equals/hashCode` across every retained
  receipt field. Consequently independently decoded copies of the same
  canonical v2 bytes, and `Report` objects derived from those copies, compare
  equal instead of depending on JVM object identity. Receipt equality remains
  intentionally stricter than hardware-evidence equality: a live path-bearing
  Snapshot and its privacy-redacted v2 representation are not equal receipts
  even when `compare(...)` finds no hardware evidence delta. No new
  path-bearing `toString()` surface was added.

- [PR #634](https://github.com/bogkom/GhidrAssist/pull/634), exact HEAD
  `c245746f03576e006d700dafbdd05be6245a15bf`, **26/26 pull-request
  workflows SUCCESS**, squash-merged as
  `f53be97979ae680083e66fcd44326da722ac3427`. The sealed portable
  FileIO receipts now extend value-based equality through the transport
  boundary: independent reads of identical canonical bytes yield equal
  `Loaded` receipts, and independent comparisons of the same pair yield
  equal `Pair` receipts. The private Pair constructor still requires its
  Report to reference the exact Snapshot objects from those Loaded inputs, so
  value equality does not weaken provenance binding.
- [PR #635](https://github.com/bogkom/GhidrAssist/pull/635), exact HEAD
  `b3d6a984ebb7a9a9c949608139b394d447ced803`, **27/27 pull-request
  workflows SUCCESS**, squash-merged as
  `e6dd95c9bf8592b0068597134bdd07da9a7de061`. Portable snapshot
  replacement permission is now bound to the exact preflight destination
  identity (`fileKey + creationTime + lastModifiedTime + size`). An
  initially absent path remains create-no-overwrite even with replacement
  permission, and a changed existing inode is refused. Replacing an existing
  snapshot first creates a private hard-link backup; the backup is deleted
  only after hardened reload plus SHA/size verification. A failed
  post-publication verification restores the old inode atomically only if the
  destination still matches the newly published inode; a foreign replacement
  is never overwritten and the recovery backup is retained if rollback cannot
  be proved safe. Deterministic Java regressions cover appeared/swapped
  targets, successful rollback and foreign-file refusal without relying on
  inode reuse. One unrelated GA-18 workflow exhausted all five bounded Maven
  Central HTTP-429 attempts before compilation; only that failed workflow was
  selectively rerun on this unchanged HEAD and then passed full build and real
  Ghidra 12.1.4.

- [PR #637](https://github.com/bogkom/GhidrAssist/pull/637), exact HEAD
  `c9c55e812475742385beb78f6f01ea26549895a7`, **42/42 pull-request
  workflows SUCCESS**, squash-merged as
  `3567125ba24b0c966229ecc9b442cbc0f88cec3e`. Snapshot overwrite
  consent in the Hardware UI is now bound before the confirmation dialog to
  an opaque `ReplacementPermit` containing the normalized target identity
  and stable parent-directory identity. Target inode swap/disappearance,
  parent replacement, wrong pathname and stale permit reuse all fail closed;
  initially absent paths remain create-no-overwrite. The UI no longer turns
  an existence check plus YES answer into raw `save(..., true)`. Three
  unrelated broad workflows exhausted all five bounded Maven Central HTTP-429
  attempts before compilation; only those failed workflows were selectively
  rerun on this unchanged HEAD and all then passed their real-Ghidra
  integrations.

**Scope/limits:** the original executable SHA is import metadata, not a digest
of the edited Ghidra Program database. Distinct executable SHA values are now
a necessary but still insufficient condition for exact candidate
classification; all existing completeness, multiplicity, alias, width and
uncertainty fences remain in force. Snapshot/FileIO value equality is receipt
identity, not evidence authorship. Replacement rollback and pre-dialog permits
protect local portable-artifact identity/consent but do not authenticate
content or firmware. No delta proves execution, accepted writes, active
SIMCR/MM, VBR/ISR state, chip-select wiring or live hardware behavior.


## POST-ACCEPTANCE CHECKPOINT — GA-14 permit-only replacement boundary (2026-12-13)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint closes the remaining public
portable-snapshot overwrite bypass and hardens one consent receipt against
same-process concurrent/retry reuse; it does not widen runtime hardware claims
or Review/Apply authority.

- [PR #639](https://github.com/bogkom/GhidrAssist/pull/639), exact final HEAD
  `2157e428bdc16ded02b9f16d329f393717cf184c`, **42/42 pull-request
  workflows SUCCESS**, squash-merged as
  `f63a70cfb6a459955c8519d0ede720f3fe38ba3f`. Portable FileIO now exposes
  create-only `save(Path, Snapshot)` for new artifacts; the legacy boolean
  overload is retained only as fail-closed compatibility and rejects
  `replaceExisting=true`. Every existing-file replacement therefore requires
  an exact `ReplacementPermit` bound to the selected pathname, target identity
  and stable parent identity instead of relying on the Hardware UI to enforce
  that rule. A matching permit is atomically consumed before publication, so
  one pre-dialog consent receipt cannot be raced by two same-process callers or
  retried after a failed matching attempt. Deterministic regressions restore
  the originally authorized inode after a refused swap and prove that the
  consumed permit still cannot be reused; existing wrong-path, parent-swap,
  symlink, rollback and foreign-file preservation fences remain covered.
  Source-safe GA-14, the full Java25/Ghidra 12.1.4 extension build and the real
  two-Program Ghidra 12.1.4 comparison all passed on the exact final HEAD.

**Scope/limits:** the single-use claim is an in-process authorization fence, not
a cross-process filesystem lock or authenticity mechanism. File identity and
transport SHA-256 still protect local publication/transport integrity only.
No snapshot, comparison delta or permit proves firmware execution, accepted
hardware writes, active SIMCR/MM, VBR/ISR state, chip-select wiring or physical
pin state, and no new path bypasses Review/Apply/Undo authorization.

## POST-ACCEPTANCE CHECKPOINT — GA-15 sealed Agentic pagination receipts (2026-12-13)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint hardens construction
integrity for read-only Agentic evidence/history receipts; it does not widen
model, tool, resume, Review/Apply or hardware authority.

- [PR #640](https://github.com/bogkom/GhidrAssist/pull/640), exact final HEAD
  `857b13d4dd2db10a9a6a26a2429caa25a121c40c`, **7/7 required
  pull-request workflows SUCCESS**, squash-merged as
  `04497460bf355f540e0fe7f28fbe96cb943cb30f`. Public
  `FindingsPage`, `IterationPage`, `EvidencePage` and `HistoryPage` remain
  immutable read surfaces with the same accessor/JSON field names but now
  have private constructors. Only the synchronized cache/registry paths can
  issue retained/omitted counts, source revisions, terminal run state and
  whole-source completeness receipts. Internal construction also rejects
  contradictory page geometry, impossible history ordinals and visible
  completeness/state contradictions, while repeated reads preserve
  record-style value equality/hash behavior. Java21 bounded/cache regressions,
  real isolated Ghidra Program evidence bridge, real ReAct cancel/Program
  switch/late-callback E2E, full Java25/Ghidra 12.1.4 extension build and
  real ReAct -> local Bearer JSON-RPC -> separate CLI/offline checkpoint all
  passed on the exact final HEAD. The JSON-RPC/CLI workflow first exhausted
  all five bounded dependency-resolution attempts on Maven Central HTTP 429
  before compilation; only that failed workflow was selectively rerun on the
  unchanged HEAD and then passed build plus the actual CodeBrowser/ReAct path.

**Scope/limits:** sealing constructors prevents in-process callers from
fabricating these cache/registry receipt objects through their public API; it
does not authenticate model/tool authorship, make terminal SUCCESS proof of
firmware execution, recover omitted evidence, persist hidden model state,
authorize session resume or grant Review/Apply authority. Existing local
Bearer authentication and source/run/revision fences remain the controlling
Automation API boundary.

## POST-ACCEPTANCE CHECKPOINT — GA-12 durable destination identity fence (2026-12-13)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint narrows a local-file
TOCTOU window in the opt-in GA-12 completed-stage cache; it does not widen
resume, Review/Apply, execution or hardware-state authority.

- [PR #641](https://github.com/bogkom/GhidrAssist/pull/641), exact final HEAD
  `e9923ad5aec5856e5f1dd6e45dbaf31a3904eead`, **30/30 pull-request
  workflows SUCCESS**, squash-merged as
  `de3d5de45986b06e5ef093329c937a7e42742867`. Durable publication now
  captures the stable identity of an existing checkpoint before the
  potentially slow fsynced temp write and requires that exact identity,
  creation/modification metadata and size immediately before the final atomic
  replacement. If the slot was absent, a file that appears before
  publication is refused rather than erased by `REPLACE_EXISTING`.
  Deterministic Java21 races replace an existing slot with a different inode
  and independently create a formerly absent slot between temp fsync and the
  final check; both foreign files survive and temp files are removed.
  Existing shared-writer, symlink, non-regular, corruption, source-key,
  interrupted-resume, Undo/Redo and fresh-JVM restore fences all remained
  green, together with the full Java25/Ghidra 12.1.4 extension build and
  broad real-Ghidra CALL/MMIO/VBR safety regressions.

**Scope/limits:** an existing destination without a stable
`BasicFileAttributes.fileKey` now fails closed for replacement. Generic Java
NIO still does not provide an atomic compare-file-identity-and-replace
primitive, so a narrow race remains after the last identity check and before
`ATOMIC_MOVE(REPLACE_EXISTING)`. The unkeyed SHA-256 remains corruption
detection rather than a MAC. No disk checkpoint authenticates another local
writer, revives hidden model/session state, authorizes Review/Apply, proves
firmware execution or establishes active SIMCR/MM, VBR/ISR or physical CS
state.

## POST-ACCEPTANCE CHECKPOINT — GA-07/08/13 safe local text publication (2026-12-13)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint hardens local export
publication for read-only evidence/review artifacts; it does not widen
analysis, Review/Apply, actor-authentication or hardware-state claims.

- [PR #642](https://github.com/bogkom/GhidrAssist/pull/642), exact final HEAD
  `022d7a3921ae3116963457ee268f5b16974c1a3e`, **50/50 pull-request
  workflows SUCCESS**, squash-merged as
  `e43c652b6042df9d98fe17f88f35c883595c7b96`. Five Hardware UI exports
  (Markdown evidence, CFG/MMIO evidence CSV, review-only naming CSV,
  combined persisted rename-audit CSV and review-provenance CSV) no longer
  turn an existence check plus overwrite confirmation into unrestricted
  `Files.writeString`. New paths are create-no-overwrite. Replacing an
  existing file requires a single-use permit captured before confirmation
  and bound to the normalized pathname, stable parent identity and exact
  regular-file identity/metadata. Wrong paths, permit reuse, replaced or
  modified files, symlinks/non-regular targets and concurrently appearing
  destinations fail closed. Review/naming exports recheck the complete
  analysis revision after modal dialogs and after rendering; the GA-13
  combined audit retains its existing revision-bound snapshot.

  A dedicated Java21 regression verifies exact UTF-8 publication,
  create-only refusal, successful authorized replacement, stale/reused/wrong
  permits, replacement-inode and concurrent-creation races, non-regular/
  symlink refusal, stale same-inode metadata and temp cleanup. The complete
  Java25/Ghidra 12.1.4 extension build and the broad real-Ghidra/GUI safety
  matrix also passed. Three broad workflows initially failed before
  compilation because Maven Central/JitPack dependencies were unavailable
  (including repeated HTTP 429); only those jobs were selectively rerun on
  the unchanged HEAD and then passed.

**Scope/limits:** this is local publication/consent identity, not a signature,
MAC, authenticated actor journal or append-only audit. Generic Java NIO does
not expose an atomic compare-file-identity-and-replace primitive, so the
narrow race after the final identity check and before atomic replacement
remains outside the guarantee. No exported text becomes Apply input solely
because it was saved, and no export proves firmware execution, active
SIMCR/MM, VBR/ISR, physical chip-select wiring or live hardware state.

## POST-ACCEPTANCE CHECKPOINT — GA-17 bounded dependency fan-out hardening (2026-12-13)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint reduces GitHub Actions
dependency-resolution herding during broad pull-request fan-out; it does not
weaken product/test failure semantics, Ghidra pinning or acceptance gates.

- [PR #643](https://github.com/bogkom/GhidrAssist/pull/643), exact final HEAD
  `93a7dd2684a0b4346c821b260f02e0eeebf135bf`, **44/44 pull-request
  workflows SUCCESS**, squash-merged as
  `8e000293c93e5a3810c5eb4c66aaa2eb5e5e65d7`. The shared Java25
  `buildExtension` helper now deterministically spreads pull-request starts
  across **0–900 seconds** (adjacent run IDs advance by 367 modulo 901) and
  uses wider bounded retry cool-down **30/60/120/240 seconds plus
  deterministic jitter**. Dependency resolution remains bounded to five
  attempts. The unrelated JitPack resolver is removed; pinned extension
  dependencies resolve through direct Maven Central `repo1.maven.org`.
  Besides explicit dependency HTTP 429, the helper recognizes only one
  additional observed transient class: at least four distinct coordinates
  simultaneously reported missing under one dependency/runtimeClasspath
  failure. One/few missing artifacts remain hard failures. Compiler, tests,
  Gradle configuration, authentication/authorization, TLS and wrapper-policy
  failures still stop immediately. No-network self-tests freeze successful
  recovery, fifth-attempt/persistent transient behavior, adjacent-run jitter,
  15-minute stagger receipts, mass-miss positive/negative controls and the
  direct-repo1-only resolver policy.

  The first candidates exposed two real CI facts rather than product
  regressions: a three-minute stagger was still too narrow, and some runners
  reported many valid Central artifacts as `Could not find` without exposing
  an HTTP status. The final exact-head matrix initially had two jobs exhaust
  all five **pure Maven Central HTTP-429** attempts before compilation.
  Only those two failed workflows were selectively rerun on the unchanged
  final HEAD; both then passed `buildExtension` and their actual real-Ghidra
  integrations (relocated VBR candidate analysis and fresh-JVM durable CFG
  checkpoint). The central full extension build, PluginPackage registration
  and GA-17 negative controls were already SUCCESS on that same HEAD.

**Scope/limits:** this reduces synchronized load but does not guarantee
availability or rate-limit behavior of Maven Central/GitHub-hosted runners.
Selective rerun of an infrastructure-only failure can still be necessary.
Retry classification remains fail-closed and does not convert an unexecuted
product test into PASS. No CI policy change implies firmware execution,
hardware state, Review/Apply authority or Supervisor/manual-GUI acceptance.

## POST-ACCEPTANCE CHECKPOINT — GA-03/11 sealed retained source-bound inventory (2026-12-13)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint hardens in-process
construction integrity for the retained RESET / indirect-JSR / MOVEC source
inventory; it does not widen static evidence into runtime execution claims.

- [PR #645](https://github.com/bogkom/GhidrAssist/pull/645), exact final HEAD
  `718c5fd30491a570e66002ca7baa1b85f2340ed2`, **27/27 pull-request
  workflows SUCCESS**, squash-merged as
  `cfdae19917480b63375fc255635338b5c4524a34`. `SourceInventory` is
  now a public immutable read class rather than a public record. The
  seven-argument legacy/source-only constructor remains public and always
  produces `sourceBound=false`; the bound constructor is package-only and is
  used only after `HardwareResetIndirectVbrSourceBinding.bind` validates
  RESET replay, identical CALL/MM function universes/direct adjacency and
  retained indirect caller/target plus MOVEC owner membership. The opaque
  `SourceBinding` is no longer exposed through a public `binding()` accessor,
  so external callers cannot take a valid receipt and invoke the record's
  former public canonical constructor to mint another `sourceBound=true`
  inventory without passing through the binder. Public read accessors,
  pagination and legacy record-style equality/hash behavior remain.

  Reflection regression requires exactly one public seven-argument
  `SourceInventory` constructor, no public `binding()` method and no public
  `SourceBinding` constructor. The dedicated RESET/indirect-MM/MOVEC source
  regression, full Java25/Ghidra 12.1.4 extension build, same-Program
  CALL-context/relocated-VBR evidence and broad real-Ghidra safety matrix all
  passed on the exact final HEAD. Two unrelated full-build workflows
  initially exhausted all five bounded direct-Maven-Central HTTP-429 attempts
  before compilation; only those two jobs were selectively rerun after the
  original fan-out completed, on the unchanged HEAD, and both then passed
  `buildExtension`, their actual real-Ghidra integrations and packaging.

**Scope/limits:** this seals public construction of the process-local source
binding receipt; it is not Program authentication, durable provenance, an
executed indirect JSR/direct CALL edge, active SIMCR/MM, selected VBR/ISR,
physical mapping or Review/Apply authority. Existing exact Program revision,
generation and stage-epoch publication fences remain authoritative.

## POST-ACCEPTANCE CHECKPOINT — GA-10/16 sealed derived RAG evidence (2026-12-13)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint hardens in-process
construction integrity for derived RAG provenance/page objects; it does not
turn index metadata into current-file, publisher, MCU or hardware-state
authentication.

- [PR #646](https://github.com/bogkom/GhidrAssist/pull/646), exact final HEAD
  `11e77c333a39dd1bde2d9d45745e78c3117b3b05`, **9/9 pull-request
  workflows SUCCESS**, squash-merged as
  `5dd4f48eee6f350951025ce35f159cd15cb8cd66`. `RAGSourceProvenance.Assessment`
  is now an immutable public read class with a private constructor and can be
  issued only by `RAGSourceProvenance.inspect(...)`. `RAGIndexedPdfPageEvidence.Page`
  likewise has a private constructor; its raw-chunk `join(...)` factory is
  package-local so derived pages are assembled inside `ghidrassist.core` by
  the same path used by `RAGEngine`. The raw `Chunk` DTO remains public and
  explicitly untrusted. Public accessors plus record-style equality/hash and
  citation rendering remain intact.

  Reflection regressions require no public constructors for both derived
  result types and require `join(...)` to remain non-public. All GA-10/16
  citation fixtures now construct pages through the package-local join,
  including malformed/legacy digest, path and library cases. RAG source
  digest/integrity, official MC68332UM PDF/folio verification, physical/
  printed-page sequence, sourced bitfield tests, profile audits and the full
  Java25/Ghidra 12.1.4 extension build with real-Ghidra regressions all
  passed on the exact final HEAD.

**Scope/limits:** sealing derived constructors prevents external in-process
code from directly minting an `OFFICIAL_MC68332UM_SHA256_AT_INDEX` assessment
or a ready-made indexed `Page` without the intended inspection/join path.
It does not make consistent raw index rows authentic. Index SHA/path/library
metadata remains index-time evidence only; opening a local PDF still requires
`RAGSourceProvenance.requireCurrentPdf`, and reviewed publisher/folio/excerpt
witnesses remain separate requirements. No RAG object proves firmware
execution, MCU selection, active SIMCR/MM/VBR/ISR, physical pin state or
Review/Apply authority.

## POST-ACCEPTANCE CHECKPOINT — GA-09 sealed derived MMIO explorer receipts (2026-12-13)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint hardens in-process
construction integrity for the read-only MMIO explorer/API presentation
receipts; it does not widen runtime, MCU-identification or write authority.

- [PR #647](https://github.com/bogkom/GhidrAssist/pull/647), exact final HEAD
  `16ae44b4cca5adbf04395e085894577d336b29d1`, **26/26 pull-request
  workflows SUCCESS**, squash-merged as
  `69dff2cb2b3ced82b4274ec18e06c322de526f94`. Raw
  `HardwareMmioExplorer.Observation` remains a public untrusted DTO.
  Derived `Row` and `Page` objects now have private constructors and can be
  issued only through `rows(...)` and `page(...)`, which retain the existing
  access/value/evidence/device-scope assignment, deterministic ordering,
  filtering, bounded pagination and truthful total semantics. Public read
  accessors plus record-style equality/hash/toString behavior remain.

  Reflection/equality regressions passed in the dedicated Java21 MMIO
  explorer workflow. The real isolated Ghidra 12.1.4 CodeBrowser/Xvfb
  stale-MMIO Listing navigation and external Swing automation path also
  passed, together with the complete Java25 extension build and broad
  real-Ghidra safety matrix. Three broad workflows initially exhausted all
  five direct-Maven-Central HTTP-429 attempts before any product compilation;
  only those failed workflows were selectively rerun on the unchanged HEAD.
  The central build and scaled-index workflow passed on the first selective
  rerun; the strict leaf-return/SIMCR workflow required one additional
  selective rerun after another pure 429 exhaustion, then passed
  buildExtension, the actual isolated Ghidra test and packaging.

**Scope/limits:** sealing derived rows/pages prevents external in-process code
from minting a ready-made `MC68332 USER-SELECTED HYPOTHESIS`, access/value
classification or pagination-total receipt without the canonical explorer
logic. Raw observations are still untrusted source data. Neither a Row nor a
Page proves runtime MMIO access, firmware execution, MCU identity, active
SIMCR/MM/VBR/ISR, physical hardware state or any Review/Apply authority.

## POST-ACCEPTANCE CHECKPOINT — GA-04/07 sealed derived source-evidence receipts (2026-12-13)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint hardens in-process
construction integrity for chip-select source selection and reconciled
Listing/CFG startup evidence; it does not widen static evidence into runtime
or physical-hardware claims.

- [PR #648](https://github.com/bogkom/GhidrAssist/pull/648), exact final HEAD
  `9aa349a78d5ff54d95d067b6903ebe618d050ede`, **28/28 pull-request
  workflows SUCCESS**, squash-merged as
  `88d51be3d87d70e4b375b227ec7a4d8bce13a263`. Raw
  `ChipSelectTable.Snapshot` remains a public CFG input, while derived
  `SelectedSnapshot` now has a private constructor and can be issued only by
  deterministic `chooseSource(...)` after bounded one-context selection.
  Likewise raw `HardwareStartupEvidenceMerge.Observation` remains public,
  while reconciled `Row` and `Report` have private constructors and are
  issued only by `reconcile(...)`, preserving deduplication, conflict/width
  handling, alias accounting, deterministic ordering and immutable read APIs.
  Public accessors plus record-style equality/hash/toString behavior remain.

  Reflection/equality regressions replaced tests that previously minted
  derived rows directly. Dedicated Java21 Conditional Chip Select, Unified
  startup evidence and three-part Overview workflows passed, together with
  source-safe GA-14 diff, complete Java25/Ghidra 12.1.4 extension build and
  the broad real-Ghidra safety matrix. No selective reruns were required on
  the final exact HEAD.

**Scope/limits:** sealing these derived objects prevents external in-process
code from bypassing the canonical one-context chip-select chooser or
Listing/CFG reconciliation when creating ready-made trusted-looking
presentation evidence. Raw snapshots/observations are still untrusted source
data. These receipts do not prove execution, active SIMCR/MM, selected
VBR/ISR, physical chip-select wiring, MCU identity or Review/Apply authority.

## POST-ACCEPTANCE CHECKPOINT — GA-01/02/03/04 sealed startup and consensus receipts (2026-12-13)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint hardens in-process
construction integrity for RESET-relative startup alternatives and
function-local static word consensus; it does not widen static source
evidence into execution or physical-hardware claims.

- [PR #649](https://github.com/bogkom/GhidrAssist/pull/649), exact final HEAD
  `908b36acef14f08e4bbf3a37cfffb535d8cb7f6b`, **27/27 pull-request
  workflows SUCCESS**, squash-merged as
  `849a72cdc112f395a8ace009ab899caa10b3bc81`. Raw
  `HardwareStartupConfig.Site` remains a public source DTO, while derived
  `Group` and `Result` now have private constructors and can be issued only
  by `analyze(...)`, preserving RESET-scope classification, literal
  alternatives, unknown-write accounting and SIMCR/MM literal-only semantics.
  Raw `HardwareStaticWordConsensus.Observation` likewise remains public,
  while its derived `Result` is issued only by `inspect(...)`, preserving
  conflict/unknown exclusion and immutable single-literal candidates.
  Public read accessors plus record-style equality/hash/toString behavior
  remain.

  Reflection/value-equality regressions passed in the dedicated RESET
  candidate configuration and conditional word-consensus workflows, together
  with Chip Select/Overview source tests, the complete Java25/Ghidra 12.1.4
  extension build and broad real-Ghidra safety matrix. One broad GA-18
  package-A workflow initially exhausted all five direct-Maven-Central
  HTTP-429 attempts before any product compilation. Only that workflow was
  selectively rerun on the unchanged exact HEAD; the rerun then passed
  buildExtension, the actual isolated Ghidra integration and packaging.

**Scope/limits:** sealing these derived objects prevents external in-process
code from directly minting trusted-looking RESET alternatives, MM literal
receipts or accepted static consensus without the canonical analysis paths.
Raw source DTOs remain untrusted. No result proves firmware execution, first
accepted SIMCR/MM write, active VBR/ISR, physical chip-select wiring, MCU
identity or Review/Apply authority.

## POST-ACCEPTANCE CHECKPOINT — GA-05/06 sealed profile-audit summary (2026-12-14)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint hardens in-process
construction integrity for profile source-coverage audit results; it does not
promote metadata coverage into documentation, MCU or hardware authentication.

- [PR #651](https://github.com/bogkom/GhidrAssist/pull/651), exact final HEAD
  `0d2e3f93a379a24d729e1de9429d86a56105d85b`, **25/25 pull-request
  workflows SUCCESS**, squash-merged as
  `b02db87fd813abedcc83cab389cb1d5bc64b7f07`. Raw
  `HardwareProfileAudit.RegisterSpec` remains public for bounded synthetic
  audits and `Issue` remains a structural finding DTO. Derived `Summary` now
  has a private constructor and is issued by production only through
  `inspect(...)`, preserving coverage-total consistency, immutable issue
  inventory, `collisionFree()`, Markdown caveats, accessors and record-style
  equality/hash/toString behavior.

  The dedicated Java21 `Hardware profile source coverage audit` passed with
  reflection guards for the private constructor and retained negative tests
  for contradictory coverage totals / malformed issue inventories. The
  complete Java25/Ghidra 12.1.4 extension build and broad real-Ghidra matrix
  also passed. Three initial broad workflow failures were infrastructure-only
  before product compilation: one GitHub-hosted Ghidra ZIP download reset and
  two bounded repository-wide Maven dependency misses. Only those failed
  workflow runs were selectively rerun on the unchanged exact HEAD; all three
  then passed buildExtension, their actual isolated Ghidra tests and packaging.

**Scope/limits:** sealing `Summary` prevents external in-process code from
minting ready-made profile coverage/collision receipts with arbitrary totals
or issue inventories. `Summary` remains metadata-only evidence: it does not
independently validate PDF bytes, publisher/edition claims, MCU identity,
runtime memory mapping, register state or physical hardware.

## POST-ACCEPTANCE CHECKPOINT — GA-10/16 sealed bitfield decode receipts (2026-12-14)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint hardens in-process
construction integrity for source-page-claimed bitfield decode results; it
does not promote static literals into execution, reset, PDF or hardware proof.

- [PR #652](https://github.com/bogkom/GhidrAssist/pull/652), exact final HEAD
  `7820079e9a39615108ed686fa49e34688e73e1fe`, **26/26 pull-request
  workflows SUCCESS**, squash-merged as
  `60eb21b0fb3977ed336aa83e493875b1319d8ca0`. Derived
  `HardwareBitfieldDecoder.FieldEvidence` and `Result` now have private
  constructors and are issued by production only through `decode(...)` / its
  internal result path. Public read accessors, immutable field lists,
  `summary()` caveats and record-style equality/hash/toString behavior remain.

  The dedicated Java21 `Hardware sourced bitfield decoder tests` retained all
  previous adversarial mask/value/page/result-construction checks by invoking
  private constructors reflectively inside the self-test, and added reflection
  guards against public construction plus deterministic value-equality checks.
  The GA-06/10/16 SYPCR/PICR/PITR source-field regression, complete Java25/
  Ghidra 12.1.4 extension build and broad real-Ghidra matrix all passed on the
  exact HEAD with no selective reruns.

**Scope/limits:** sealing these derived objects prevents external in-process
code from minting ready-made `DECODED MC68332` fields/results independently
of the selected profile/register/complete-literal decode path. The result is
still static source interpretation only: it does not authenticate local/RAG
PDF bytes or edition, prove instruction execution/write order, establish
reset values, active SIMCR/MM/VBR/ISR state or physical pin/hardware state.

## POST-ACCEPTANCE CHECKPOINT — GA-17 resilient pinned Ghidra fetch batch 1 (2026-12-14)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint hardens only GitHub
Actions transport for the exact Ghidra 12.1.4 PUBLIC distribution; it does
not alter product evidence semantics or any hardware/Apply authority.

- [PR #654](https://github.com/bogkom/GhidrAssist/pull/654), exact final HEAD
  `db8ed4dd614d33dce5437c5a1335190f515ba2c1`, **14/14 pull-request
  workflows SUCCESS**, squash-merged as
  `0f5e6e357e3fc03d16a5cfbf63929afa8de13710`. New
  `tools/ci/fetch-pinned-ghidra-12.1.4.sh` is GitHub-Actions-only, uses the
  exact official 12.1.4 PUBLIC release URL and reviewed SHA-256 pin, refuses
  preexisting/symlinked target paths, downloads to a temporary file with
  bounded `curl --retry-all-errors`, verifies SHA-256 before extraction,
  validates the expected Ghidra layout and only then publishes
  `GHIDRA_INSTALL_DIR`.

  A no-network shell self-test covers successful staged download, exact URL/
  pin/flags, off-Actions refusal, cleanup and curl-56 failure. The dynamic
  GA-17 workflow contract now requires the shared helper and forbids retained
  inline URL/PIN/unzip logic in the migrated set while preserving the previous
  inline-pin contract for not-yet-migrated build workflows. Thirteen formal/
  current real-Ghidra workflows were migrated, including the five CPU32
  headless workflows previously unified for dependency retry, RESET interior,
  relocated VBR, vector/reset correlation, pointer Review/Apply/Undo/Redo and
  the central extension integration build. Existing buildExtension dependency
  retry classification and Gradle/Ghidra pins are unchanged.

  Earlier candidate `b3eede4bb5bcc3eac906a678226145eba19577d0` correctly
  FAILED because the new Contents-API helper was invoked directly by its
  self-test despite mode 0644; the self-test was fixed to invoke it through
  `bash`. Later candidate `0933c6145bf4a6a37c27e886faccf87de7432745`
  correctly FAILED source-contract tests that still required the release URL/
  pin inline in `hardware-vector-reset-correlation.yml`; both contract suites
  were updated to verify pinning in the shared helper and helper-before-build
  ordering in the workflow. Neither failed candidate is relabeled PASS.

**Scope/limits:** this reduces transient CI download failures such as the
observed `curl (56) Recv failure: Connection reset by peer`. It does not
guarantee third-party availability, relax checksum verification, change
Maven/Gradle dependency retry policy, prove firmware execution or physical
hardware state, or grant Review/Apply authority.

## POST-ACCEPTANCE CHECKPOINT — GA-06/10/16 sealed geometry/partition reports (2026-12-14)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint hardens in-process
construction integrity for six MC68332 geometry/partition audit reports; it
does not promote profile/source geometry into runtime or physical-hardware
claims.

- [PR #657](https://github.com/bogkom/GhidrAssist/pull/657), exact final HEAD
  `68ba1236adac79d37050b230bea4d46b542426b7`, **34/34 pull-request
  workflows SUCCESS**, squash-merged as
  `f808204aa88cc4761c1f61291da05e314c06d72a`. Derived `Report` objects
  for SIM evidence partition, whole-device evidence partition, SIM auxiliary
  geometry, TPURAM geometry, TPU geometry and QSM geometry now have private
  constructors and are issued by production only through each class's
  `inspect(...)` path. Public `Row` DTOs and read-only accessors remain,
  together with immutable row/count inventories and value equality/hash
  behavior.

  This closes a real construction bypass: the geometry report constructors
  previously enforced MC68332 completeness primarily by expected row count,
  allowing external code to wrap arbitrary rows in a trusted-looking complete
  report without the canonical profile, offset, width, access and source-page
  checks performed by `inspect(...)`. Partition reports likewise can no
  longer be minted from arbitrary row/count inventories.

  A new combined Java21 workflow compiles all six views and runs six
  self-tests. Reflection guards require private report constructors while
  retaining the previous foreign/incomplete-report negative tests by
  deliberate reflective construction inside tests. Profile/PDF/RAG source
  gates, the complete Java25/Ghidra 12.1.4 extension build and the broad
  real-Ghidra matrix also passed. One final computed-CALL/XREF workflow
  initially exhausted all five Maven Central HTTP-429 attempts before any
  product compilation; only that workflow was selectively rerun on the
  unchanged exact HEAD, then passed buildExtension, the actual isolated
  Ghidra test, packaging and artifact upload.

**Scope/limits:** sealing these reports prevents external in-process code from
minting ready-made MC68332 geometry/partition receipts without canonical
profile inspection. Raw rows remain DTOs, and all reports remain static
profile/source evidence only. They do not authenticate local PDF bytes or
edition, prove firmware execution, active SIMCR/MM/VBR/ISR, runtime
peripheral values, TPU/QSM activity, TPURAM contents, chip-select wiring or
physical hardware state.

## POST-ACCEPTANCE CHECKPOINT — GA-17 resilient pinned Ghidra fetch batch 2 (2026-12-14)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint continues CI transport
hardening for the exact Ghidra 12.1.4 PUBLIC distribution; it does not alter
product evidence semantics, hardware claims or Review/Apply authority.

- [PR #661](https://github.com/bogkom/GhidrAssist/pull/661), exact final HEAD
  `2d15247d1d1e3548efb6de0c7b3a1688f597bfba`, **16/16 pull-request
  workflows SUCCESS**, squash-merged as
  `0518e909b124aa90834b5e5ee2f8c5cf57c3cac3`. Thirteen additional
  genuine-Ghidra workflows now use the shared
  `fetch-pinned-ghidra-12.1.4.sh` helper instead of retaining inline release
  URL/SHA/unzip logic: GA-02/11 joint Ghidra, GA-02/12 integration, bounded
  indirect CALL, strict leaf return, GA-09 CodeBrowser Listing GUI, GA-12
  durable restart, GA-12/15 Agentic, GA-12 isolated project copy, GA-12
  partial-function resume, GA-12 mid-function restart, GA-13 receipt restart,
  GA-14 two-Program diff and GA-15/18 cancel-switch E2E.

  The dynamic GA-17 contract now requires the shared fetch helper for this
  expanded migrated set, forbids retention of the old inline archive pin/root/
  unzip sequence, and preserves helper-before-network/build ordering. GA-12
  genuine workflow contract assertions were updated for the migrated source
  form. All migrated real workflows passed on the unchanged exact HEAD,
  including GUI/Xvfb CodeBrowser, cross-JVM restart/receipt, Agentic,
  two-Program diff, Review/Apply/Undo/Redo and CALL/VBR/SIMCR integrations.
  No selective reruns were required.

**Scope/limits:** the helper still verifies the same official release SHA-256
and expected layout before exposing `GHIDRA_INSTALL_DIR`. This reduces
duplicated download logic and transient transport fragility only; it does not
guarantee GitHub/Maven availability, weaken dependency/build failure
classification, prove firmware execution or physical hardware state, or grant
Review/Apply authority.

## POST-ACCEPTANCE CHECKPOINT — GA-17 resilient pinned Ghidra fetch batch 3 (2026-12-14)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint completes the next
explicitly tracked group of duplicated Ghidra-download workflows; it changes
CI transport only, not product evidence semantics or hardware/Apply authority.

- [PR #662](https://github.com/bogkom/GhidrAssist/pull/662), exact final HEAD
  `451b080892e3be1b375d8077541afc3e1527c85d`, **9/9 pull-request
  workflows SUCCESS**, squash-merged as
  `6686abd7b3408123b9f7ec1a4fbf2750bb8b49db`. Six additional workflows
  now use `tools/ci/fetch-pinned-ghidra-12.1.4.sh`: GA-15/18 real ReAct
  JSON-RPC/CLI E2E, GA-18 Review Copy, isolated GUI regression, GA-13
  receipt fail-closed, PluginPackage registration and publish-release.
  Their GUI, receipt, packaging and release-specific logic remains unchanged.

  The dynamic GA-17 contract requires the helper path trigger, exactly one
  shared fetch invocation before network/build helpers, and forbids the old
  inline archive URL/digest/root/unzip sequence for this migrated set. In
  actual CI every migrated workflow reached the SHA-verified shared fetch
  successfully. Real CodeBrowser/ReAct, isolated GUI PluginTool/policy,
  Review Copy prepare/apply/undo + paging/checkpoint/tamper denial, receipt
  codec/build, PluginPackage registration and release build all passed.
  No selective reruns were required.

**Scope/limits:** the shared helper retains the exact official Ghidra 12.1.4
PUBLIC URL, reviewed SHA-256 pin, bounded retry-all-errors transfer,
fail-closed path/layout checks and only publishes `GHIDRA_INSTALL_DIR` after
verification/extraction. This does not guarantee external service
availability, weaken Gradle/dependency failure semantics, prove firmware
execution or physical hardware state, or grant Review/Apply authority.


## POST-ACCEPTANCE CHECKPOINT — GA-17 shared exact-head build topology and archive cache (2026-12-15)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint records the completed
post-acceptance CI consolidation from PR #671 through PR #679. It changes
build transport, routing and cache ownership only; it does not widen product,
firmware, hardware, GUI or Review/Apply claims.

- [PR #671](https://github.com/bogkom/GhidrAssist/pull/671), exact final HEAD
  `a0d7a238c2270dc5a31dda5e90c50bad2efdf856`, **35/35 shared jobs
  SUCCESS**, squash-merged as
  `ad55765c96b2ac4f9cb4e08fca3cc6fb6457e4ce`. Four GA-12 restart/
  persistence suites plus the broad Hardware integration workflow became
  reusable consumers of one exact-head Java25/Ghidra 12.1.4 extension ZIP.
  The shared caller owns pull-request concurrency; direct/manual fallbacks
  remain local and isolated.

- [PR #673](https://github.com/bogkom/GhidrAssist/pull/673), HEAD
  `a0b65422ae6dc7378e6515085c54f0974db93f0a`, **38/38 SUCCESS**,
  merged as `5d0f39253b5963adba08db4e97b164527b8b8c17`. The shared artifact
  was extended to the ReAct cancel/switch CodeBrowser E2E, ReAct
  JSON-RPC/CLI E2E and GA-12/15 read-only Program Agentic bridge without
  changing cancellation, Program-identity, checkpoint or evidence-completeness
  assertions.

- [PR #674](https://github.com/bogkom/GhidrAssist/pull/674), HEAD
  `2a201005adfd8a4d866a02f4fac63ddc8e283949`, **30/30 SUCCESS**,
  merged as `aefb490af0118c4affa6d09ecd71fe22780e3f73`. GA-01 RESET
  exact-entry/interior refusal and GA-12 isolated project reopen now use the
  same SHA-256-attested PR artifact while preserving standalone push/manual
  builds and the corruption/tamper/persistence gates.

- [PR #675](https://github.com/bogkom/GhidrAssist/pull/675), HEAD
  `9536a87d0c1525e8ed55c4c2647728bdbe7e1b1b`, **44/44 SUCCESS**,
  merged as `3f42fe07b3a5ac4eff3a77b0437d682aaca0657c`. Vector/RESET
  correlation reuses the shared ZIP while retaining installed-member
  attestation, runtime decoder CodeSource provenance and master/manual local
  fallback.

- [PR #676](https://github.com/bogkom/GhidrAssist/pull/676), HEAD
  `4bf3011be2656ff8d198e9e8f6537df1cabffea8`, **48/48 SUCCESS**,
  merged as `99dab21501dc2827c37a59425892223aee012147`. GA-09
  CodeBrowser Listing, isolated Swing GUI policy and GA-18 Review Copy suites
  became shared-artifact consumers; Xvfb/Swing assertions, GUI-06 BLOCKED
  semantics and Review/Apply/Undo boundaries remain unchanged.

- [PR #677](https://github.com/bogkom/GhidrAssist/pull/677), HEAD
  `abad3754c2e6e79df5d1878418d11c67c589cda1`, **52/52 SUCCESS**,
  merged as `1d1065ed3ab4c139aa39590eaa05aab6b37e2d4c`. GA-13 receipt
  packaging and PluginPackage registration/discovery reuse the shared
  artifact. Release-candidate PR validation is a native read-only shared job;
  actual `publish-ghidra-release.yml` stays manual-only on master with
  `contents: write`, immutable version/tag checks and `gh release create`
  outside the reusable workflow graph.

- [PR #678](https://github.com/bogkom/GhidrAssist/pull/678), HEAD
  `8549390a119f908876c07757b19b37f6abff4a90`, **52/52 SUCCESS**,
  merged as `d901b56f8915bdefaab92328c68a8f076700ea00`. The dynamic
  GA-17 contract now fails closed repository-wide unless
  `shared-ghidra-headless.yml` is the only extension-build workflow with a
  pull-request trigger; every other extension-build workflow must be a
  reusable exact-artifact consumer, except the dispatch-only manual release
  workflow.

- [PR #679](https://github.com/bogkom/GhidrAssist/pull/679), exact final HEAD
  `cf22af451e7dac3daad7f3fe355f23c2bfe80f8b`, source contract
  **SUCCESS** and shared run #30 **52/52 SUCCESS** after one selective rerun
  on the unchanged HEAD, squash-merged as
  `af34e2498876f780511dfd557a0b384f9c9be844`. All reusable
  extension-build consumers now restore the repository-owned official Ghidra
  archive cache before the pinned fetch helper. The shared build is the sole
  cache producer; consumers are restore-only, still re-verify the fixed
  archive SHA-256 and retain the bounded official-network fallback. The first
  run attempt was 51/52 because a GitHub runner received HTTP 403 from
  `packages.microsoft.com` during X11 package setup, before product
  execution. Only that failed ReAct JSON-RPC/CLI job was rerun; attempt 2
  passed X11 setup, cache restore, pinned fetch, shared ZIP digest
  verification, actual CodeBrowser/ReAct E2E and offline checkpoint
  persistence.

After #679 merged, all three automatically triggered standalone master lanes
also passed on merge SHA `af34e2498876f780511dfd557a0b384f9c9be844`:
Hardware integration run #2325 **SUCCESS**, vector/RESET run #396 **2/2
SUCCESS**, and RESET-interior run #461 **2/2 SUCCESS**. Their shared-artifact
download/verification steps were skipped and their local Java25
`buildExtension` fallbacks executed, confirming that PR deduplication did not
remove independent push-mode build evidence.

**Scope/limits:** the shared ZIP and archive cache reduce duplicate builds,
downloads and Maven/GitHub transport pressure. They do not relax SHA-256
verification, exact-head binding, Java/Ghidra pins, isolated Program/project
boundaries, fail-closed hardware evidence semantics, GUI/Supervisor acceptance
distinctions or Review/Apply/Undo authorization. Cache presence is transport
evidence only and does not prove firmware execution, MCU identity, active
SIMCR/MM/VBR/ISR or physical hardware state.


## POST-ACCEPTANCE CHECKPOINT — GA-17 first-party Actions Node 24 generations (2026-12-15)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint records the next
post-acceptance CI-runtime hardening after the shared exact-head build/cache
checkpoint above. The changes update first-party GitHub Actions runtime
generations and deterministic source contracts only; they do not widen product,
firmware, hardware, GUI or Review/Apply claims.

- [PR #681](https://github.com/bogkom/GhidrAssist/pull/681), exact final HEAD
  `e15076416e9f37465f11e5f19451111b4d7ff955`, source contract
  **SUCCESS** and shared run #31 **52/52 SUCCESS**, squash-merged as
  `eeb9fbb4ddb3737ad3689050194bbe746fee0aa2`. All repository workflow
  uses of `actions/checkout@v4`, `actions/setup-java@v4` and
  `actions/setup-python@v5` were migrated to `checkout@v7`,
  `setup-java@v6` and `setup-python@v7`. The deterministic GA-17 runtime
  contract recorded exact repository counts: checkout **130**, setup-java
  **126**, setup-python **7**. Existing Java 21/25 selections, trigger paths,
  permissions and shared exact-head topology were retained.

- [PR #682](https://github.com/bogkom/GhidrAssist/pull/682), exact final HEAD
  `9aef7034771db3be16cb21af9ea72c81e52cd6ae`, source contract
  **SUCCESS** and shared run #34 **52/52 SUCCESS**, squash-merged as
  `33d1916318328e73201f0355fee3816a59333259`. Repository-owned Ghidra
  archive cache consumers now use `actions/cache/restore@v6`, the sole
  shared producer uses `actions/cache/save@v6`, evidence/artifact producers
  use `actions/upload-artifact@v7`, and shared-artifact consumers use
  `actions/download-artifact@v8`. The source contract records exact counts:
  cache restore **43**, cache save **1**, upload **45**, download **44**, with
  zero generic `actions/cache` uses.

  Two earlier #682 candidates are intentionally retained as failure evidence,
  not relabeled PASS. HEAD `68ed0e1e9f469a8d3e289b8ee03fb1bec4a773bd`
  exposed stale deterministic contracts that still required v4 cache/artifact
  actions. HEAD `1fdcfb607c29ec1bfd5e969e4d16c57584be2640` fixed the
  repository-wide and GA-12 contracts and reached **51/52 SUCCESS** in shared
  run #33; the remaining deterministic failure was the GA-01 vector workflow
  source contract still expecting `download-artifact@v4` and
  `upload-artifact@v4`. Final HEAD `9aef7034` changed only those two stale
  expectations before the 52/52 exact-head pass.

After #682 merged, all six automatically triggered standalone master workflows
passed on merge SHA `33d1916318328e73201f0355fee3816a59333259`:
RESET-interior run #465, PluginPackage registration run #83, computed
CALL/XREF run #1169, vector/RESET run #398, Hardware integration run #2327 and
isolated GUI run #63 were all **SUCCESS**. These push-mode runs exercise the
non-PR fallback paths independently of the shared PR artifact routing.

**Scope/limits:** this checkpoint changes CI action runtime transport only.
It does not alter Ghidra 12.1.4 or Java version pins, extension semantics,
SHA-256 verification, Program/project isolation, fail-closed hardware evidence,
Review/Apply/Undo authorization, GUI/Supervisor acceptance distinctions, or
firmware data. The repository has no self-hosted runner configuration in this
workflow set; therefore this evidence verifies the configured GitHub-hosted CI
paths, not compatibility with an unconfigured private runner.


## POST-ACCEPTANCE CHECKPOINT — GA-17 bounded jobs, token authority and pinned runner image (2026-12-16)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint records two additional
post-acceptance CI hardening packages. They constrain GitHub Actions execution
boundaries only; they do not widen product, hardware, firmware, GUI or
Review/Apply claims.

- [PR #684](https://github.com/bogkom/GhidrAssist/pull/684), exact final HEAD
  `ef2ee6b0b0f855d0077c767878baf54f57291000`, **11/11 top-level
  workflow SUCCESS** including shared run #36 **52/52 SUCCESS**, squash-merged
  as `0d6b9eeaac091ad3f122e6cb5823ee41ea2fcdae`. The remaining 13
  runner-backed jobs now have explicit bounded `timeout-minutes`; four jobs
  that previously inherited implicit token authority now declare
  `contents: read`. The repository-wide GA-17 contract dynamically audits
  all **121 workflows / 131 runner jobs**, rejects missing or >60 minute
  timeouts, implicit token authority, `permissions: write-all`,
  `pull_request_target`, `workflow_run`, unverified self-hosted runners and
  write authority outside the dispatch-only manual release workflow.

  Initial #684 HEAD `9e61345a0608dcc1bf57f6bff06def2738649843`
  is retained as deterministic failure evidence: all workflow changes that ran
  were green, but the newly added source auditor incorrectly returned the full
  `contents: write` line instead of the permission scope and rejected the
  valid manual release boundary. Final HEAD `ef2ee6b0` fixed only that
  capture bug. After merge, the three automatically selected master push
  workflows were **3/3 SUCCESS**.

- [PR #685](https://github.com/bogkom/GhidrAssist/pull/685), exact final HEAD
  `9ea3933cafff72b2ff76db29e4df45e4732370b9`, **78/78 top-level
  workflow SUCCESS** and shared run #38 **52/52 SUCCESS**, squash-merged as
  `c11f9808175a02b97d2719ce57659e03dad41443`. All 121 workflow files
  now pin GitHub-hosted runner jobs to explicit `ubuntu-26.04`; the dynamic
  boundary contract requires the same exact label for all 131 runner jobs.
  Runtime logs independently confirmed that real jobs received image
  `ubuntu-26.04`, so the contract is not relying on the moving
  `ubuntu-latest` alias.

  The earlier #685 candidate
  `dab869c72d48b2032138f8da84edad440e4ae2f7` pinned Ubuntu 24.04 and
  is intentionally rejected rather than relabeled PASS. Shared attempt 1 was
  infrastructure FAILED after Maven Central transport/rate limiting exhausted
  the bounded dependency retries. Selective attempt 2 on the same SHA passed
  the central build but GA-09 CodeBrowser became **BLOCKED** after its
  300-second synthetic GUI harness limit on the actual `ubuntu-24.04`
  runner. The last green comparator on `ubuntu-26.04` completed that same
  main CodeBrowser test in about 47 seconds. The final 26.04 candidate restored
  the GA-09 CodeBrowser step and the complete shared fan-out to SUCCESS.

After #685 merged, master triggered 40 push workflows on exact merge SHA
`c11f9808175a02b97d2719ce57659e03dad41443`. The first pass was
**39/40 SUCCESS**: Hardware integration failed before product regressions when
the local Java25 build simultaneously could not resolve 15 existing Maven
Central coordinates despite the bounded cooldown/retry sequence. Only that
failed job was rerun on the unchanged merge SHA. Attempt 2 completed the local
extension build, GA-08 Apply/reopen checks and the remaining real synthetic
Ghidra regressions, producing final master push evidence **40/40 SUCCESS**.
The first transport failure remains recorded as FAILED evidence.

**Scope/limits:** runner-image pinning and CI authority/timeout controls are
execution-environment evidence, not firmware execution or physical hardware
evidence. Ghidra stays pinned to 12.1.4 PUBLIC; Java 21/25 roles, SHA-256
verification, exact-head binding, Program/project isolation, fail-closed
hardware semantics, Review/Apply/Undo authorization and GUI/Supervisor
acceptance distinctions remain unchanged.


## POST-ACCEPTANCE CHECKPOINT — GA-17 immutable Actions and checkout credential isolation (2026-12-16)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint records the next two
repository-wide CI supply-chain hardening packages after the bounded-job and
pinned-runner checkpoint above. The changes constrain workflow execution
authority only; they do not widen product, hardware, firmware, GUI or
Review/Apply claims.

- [PR #687](https://github.com/bogkom/GhidrAssist/pull/687), exact final HEAD
  `5b0ecf5721ad24bed1c12266180ab93f4c2f6b18`, **78/78 top-level
  workflow SUCCESS** and shared run #40 **52/52 SUCCESS**, squash-merged as
  `adf6dcec8c775ab4a0352787abc27dc1bdb09b2a`. All first-party GitHub
  Actions refs in the 121 workflow files are pinned to immutable commit SHAs
  while retaining readable major-version comments:
  checkout `3d3c42e5aac5ba805825da76410c181273ba90b1`,
  setup-java `d1374f8ac74474200d16ef8ecee22c7ae7a51880`,
  setup-python `6d4fd22b20465ccc0f7354476588e8df7c9ca0e0`,
  cache/restore/save `55cc8345863c7cc4c66a329aec7e433d2d1c52a9`,
  download-artifact `9000827ccba6bdab643e8b6fd33ac0654aef8333`
  and upload-artifact `cf430e030ddbb5b0abf93d22962f4752f3646cd9`.

  The deterministic action-runtime contract requires those exact immutable
  refs with the existing repository-wide counts: checkout **130**,
  setup-java **126**, setup-python **7**, generic cache **0**, cache restore
  **43**, cache save **1**, upload **45** and download **44**. A mutable tag,
  branch, unexpected commit or count drift now fails the source gate.
  After merge, all **40/40** automatically triggered master push workflows
  completed SUCCESS on merge SHA `adf6dcec8c775ab4a0352787abc27dc1bdb09b2a`.

- [PR #688](https://github.com/bogkom/GhidrAssist/pull/688), exact final HEAD
  `dd11e94d336ff3917cee35907b0fd1efb138061b`, **78/78 top-level
  workflow SUCCESS** and shared run #41 **52/52 SUCCESS**, squash-merged as
  `44c8e15e205cd1ba9ad4a52b9c7a9b76abd8ce18`. Every one of the
  repository's **130** checkout steps now sets
  `persist-credentials: false`. The GA-17 workflow-boundary contract
  verifies this dynamically across all **121 workflows / 131 runner jobs**,
  and also fails closed if workflow YAML later introduces `git push`,
  `git tag` or `git commit` without an explicit security redesign.
  `gh release` remains allowed only in the existing dispatch-only manual
  release workflow with the sole `contents: write` authority.

  The pre-change audit found no workflow-level `git push`, `git tag` or
  `git commit`; the only remote publishing command is the already-authorized
  manual `gh release` path, which does not require checkout-persisted Git
  credentials. The exact-head source marker reported
  `workflows=121 runner_jobs=131 checkout_steps=130 runner=ubuntu-26.04`.

After #688 merged, master triggered **40** push workflows. The first pass was
**39/40 SUCCESS**. The sole failure was infrastructure-only: the standalone
GA-01 RESET-interior `actual-ghidra` job exhausted all five bounded dependency
retries because Maven Central returned HTTP 429 for the existing runtime
coordinates before any product regression executed. That failure remains
recorded as FAILED evidence. Only the failed job was rerun on unchanged merge
SHA `44c8e15e205cd1ba9ad4a52b9c7a9b76abd8ce18`; attempt 2 completed
the local Java25 extension build, real synthetic CPU32 RESET-interior test,
SHA-256 receipt and artifact publication. Final master push evidence is
**40/40 SUCCESS**.

**Scope/limits:** immutable Action refs and checkout credential isolation are CI
supply-chain controls, not firmware execution or physical hardware evidence.
Ghidra remains pinned to 12.1.4 PUBLIC; Java 21/25 roles, pinned Ubuntu 26.04
runner, SHA-256 verification, exact-head binding, Program/project isolation,
fail-closed hardware semantics, Review/Apply/Undo authorization and
GUI/Supervisor acceptance distinctions remain unchanged.


## POST-ACCEPTANCE CHECKPOINT — GA-17 standalone Gradle dependency cache (2026-12-16)

GA-01–GA-18 remain **18/18 DONE**. This checkpoint records the standalone
Java 25 extension-build cache hardening from PR #690. The change reduces
repeated Maven Central dependency traffic in independent push/manual fallback
builds; it does not widen product, hardware, firmware, GUI or Review/Apply
claims.

- [PR #690](https://github.com/bogkom/GhidrAssist/pull/690), exact final HEAD
  `37e4c87b6c8f96fe29a65d3b8ba4fad65ee37a61`, GA-17 source gate
  **SUCCESS** and shared run #42 **52/52 SUCCESS**, squash-merged as
  `3a10d854a7ffadc97a2635d184e8b076b6ecdb52`. Six independent
  extension-build fallbacks now enable the `setup-java` Gradle cache while
  retaining their existing Java 25 local `buildExtension`, pinned Ghidra
  fetch, bounded transient retry helper, SHA-256 checks and real regression
  gates: RESET-interior, isolated GA-12 project reopen, Hardware integration,
  vector/RESET, isolated GUI and PluginPackage registration. A deterministic
  GA-17 source contract requires the cache on this standalone push set.

After merge, five workflows were automatically selected on exact master SHA
`3a10d854a7ffadc97a2635d184e8b076b6ecdb52`: Hardware integration,
PluginPackage registration, RESET-interior, isolated GUI and vector/RESET.
Four passed on attempt 1. Vector/RESET attempt 1 is intentionally retained as
**FAILED infrastructure evidence**: its local Java 25 build exhausted all five
bounded attempts because Maven Central returned explicit HTTP 429 responses
for the existing dependency coordinates before any product regression ran.
Only the failed `genuine-cpu32-headless` job was rerun on the unchanged SHA.
The selective rerun completed the local extension build, installed-member
attestation, genuine synthetic CPU32 STORE/MOVEC positive and negative recovery
controls, runtime decoder CodeSource provenance and evidence publication.
Final master-push evidence is **5/5 workflow SUCCESS**.

**Scope/limits:** dependency caching is transport resilience, not proof of
firmware execution or physical hardware state. Cache restoration does not
replace the bounded retry/fail-closed behavior, dependency integrity, exact
source SHA, Ghidra 12.1.4 PUBLIC/Java version pins, Program/project isolation,
Review/Apply/Undo authorization, GUI acceptance distinctions or static-hardware
uncertainty rules. The first HTTP 429 failure remains FAILED evidence and is
not relabeled PASS.
