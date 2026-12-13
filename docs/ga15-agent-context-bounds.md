## 2026-12-01 — GA-15: revision-pinned model iteration history pages

The process-local `FindingsCache.iterationPage(offset,limit[,revision])` now
returns bounded, immutable, **chronologically ordered model-summary** pages
(up to 100 retained entries per page). Each row carries an absolute one-based
iteration ordinal; after the oldest 100-entry retention window rolls, the
ordinal continues from the original generation instead of resetting to 1.
The page explicitly exposes retained count, total accepted iteration count,
the number of prior summaries evicted, `historyIncomplete`,
`sourceIncomplete`, `hasMore`, and the same monotone source revision as
the ranked finding pages. Oversized, missing or negative page budgets fail
closed; stale revision requests are rejected even if the history text itself
did not change because later tool findings, score edits, summary additions or
clear/repopulation altered the run's source.

`AgenticEvidenceRegistry.historyPage` gates these read-only receipts by the
**same exact Program object identity, Program revision, imported binary SHA,
run token and required source generation** as the original findings pages.
A nonzero offset requires the expected run token and version, so two
different investigations cannot be silently stitched. Program unload
removes both views, and replacement Agentic runs have independent history
generations. No model is invoked and original iteration summaries are not
reinterpreted as trusted hardware observations.

The same read-only history page is available through local **Bearer-protected
Automation API v3** method `agentic.history.page` and
`ghidrassist-agent agentic-history`. It accepts `offset` (0..1000) and
`limit` (1..100); after the first page, callers must pin
`expected_run`, `expected_findings_revision` and
`expected_program_revision` received from the first page. The response
contains the untrusted `agentic.history.rows` plus exact run identity,
source-loss counters and `read_only=true`; it **never** grants execution,
Apply or model-state restoration. The existing `agentic.findings.page`
response and checkpoint contract remain unchanged. The RPC route requires
the current Program, refuses Program changes during reads and inherits
the server's loopback/Bearer admission checks.

This is a retained-history view only: no `complete` or `resumable`
assertion is promoted from an individual page; authoritative completion
still requires the existing versioned finding evidence, exact terminal run,
valid source identity and independent Review. Evicted/shortened model text
remains marked incomplete; raw content is untrusted data and existing
user-facing Markdown presentation remains escaped. Java21 cache/registry
regressions and Python CLI source-contract tests cover pagination, loss,
staleness and run replacement. Exact-head Ghidra 12.1.4 PUBLIC/Java25
extension build and genuine synthetic integration are required before merge.
GA-12/15/18 remain PARTIAL.

# GA-15 — bounded agent findings and investigation history

The existing ReAct `FindingsCache` now has deterministic, **local**
limits independent of LLM/remote service behavior. This hardening is
stacked on immutable PR #49 and does not modify the tool registry,
approval policy or MCP server routing.

## Evidence limits and explicit truncation

- Retained findings are capped by constructor request, which must be in
  the range 1..1000 (default 100).
- A retained fact is at most 2048 characters; evidence at most 2048;
  tool provenance name at most 128 characters.
- Automatic text extraction inspects at most the first 128 Ki characters
  and first 2000 lines of a tool response. Skipped text is **not** treated
  as inspected: an explicit low-relevance `SOURCE INCOMPLETE` finding
  records the omission.
- Extraction retains the individual evidence line, not a full multi-MB
  tool transcript for every finding. This bounds prompt history growth
  while preserving the name of the originating tool.
- `formatForPrompt` and `formatDetailed` tolerate negative/zero limits
  without throwing, and 1–3 character limits do not construct a
  negative-length substring.
- At most 100 completed iteration summaries of up to 2048 characters
  remain. The oldest summaries are evicted, and displayed iteration
  ordinals remain monotonically consistent until explicit `clear()`.
- The complete original evidence MUST be retrieved separately from its
  source when exact instructions/values beyond the truncated text are
  needed. Incomplete or cached agent text cannot independently prove
  runtime firmware paths, physical MCU identity or current Ghidra state.

## Verification and integration gate

Java 21 standalone negative bounds tests run in GitHub Actions; the
full extension build uses Ghidra **12.1.4 PUBLIC**. Test the resulting
exact commit/ZIP on an isolated Ghidra project through the existing
GA-18 private Supervisor and the owner's standing test authorization.
A CI success is not a local real-Ghidra PASS. No second programming
Codex session, original firmware edits or OAuth changes are needed.

## 2026-11-03 — sticky source-incompleteness receipt (GA-15)

The earlier source truncation receipt was a relevance-ranked `Finding`.
When `maxFindings=1`, an earlier score-10 finding can evict a later
score-10 `SOURCE INCOMPLETE` marker. That leaves the agent prompt with
no explicit warning even though the tool output was only partially read.

The cache now tracks `sourceIncomplete` independently of the findings
budget and prepends a fixed, trusted `SOURCE INCOMPLETE` message to prompt,
detailed summary and compact/progress views. User/tool text cannot set this
receipt through an ordinary `addFinding` call; it is set only when an
actual output extraction is capped by the byte/line budget and cleared
only by `clear()`. The original marker may still appear among retained
findings, but its eviction cannot create a false-complete context.
Java regression includes the score-10 tie under capacity 1, independent
summary views, reset behavior, and unchanged bounded finding count.
No remote model calls, firmware data, Supervisor plans, host or GUI tests.

## ReAct cancellation, Program-source invalidation and late callbacks (2026-11-07)

A live ReAct run now registers a per-run cancellation hook with its
published read-only findings. Changing the active CodeBrowser Program
invalidates the old entry **before** invoking the hook, so an old source
cannot be paginated or revived by switching back to it. The hook is bound
to the exact `CompletableFuture<ReActResult>`: stale callbacks may not
cancel a newer run of the same orchestrator. The registry calls
cancellation without holding its monitor so the ReAct completion handler
may safely re-enter. Completed runs are invalidated without cancellation.

A model provider may call `onError` **synchronously** from its
cancellation method. ReAct now makes the `CANCELLED` result terminal
*before* invoking provider cancellation, so the late error cannot
overwrite it with `ERROR`. The deterministic Ghidra fixture verifies
this in both cancellation and Program-switch scenarios.
A cancelled ReAct response includes the actual dispatcher-accepted
tool-call count already observed. Late model updates, tool-count
callbacks, reflection or synthesis are ignored after the run has
completed. This is a delivery/status guard, **not** rollback or a claim
that already executed tools had no effect.

Two model-free real CodeBrowser/Xvfb scenarios verify both manual
cancellation and the GUI switch A→B→A while a real Ghidra read-only
tool has already completed but the scripted LLM response is delayed.
A real external CLI process checks the production JSON-RPC state,
cancelled/incomplete checkpoints and the lack of late UI/source
resurrection. The normal SUCCESS path remains independently covered.
Only the model response is scripted inside unbundled test sources.

## GA-15/18 deterministic end-to-end evidence regression (2026-11-07)

A separate CI workflow drives the real ReAct state machine and
native read-only `ga_get_current_address` tool on a synthetic
Ghidra CodeBrowser Program. Its only test double is the LLM
response generator, isolated in the test harness and never
packaged into the extension. An external process invokes the
production `ghidrassist-agent` through the genuine Bearer-protected
loopback JSON-RPC server while ReAct is RUNNING and after
SUCCESS; result pages, stale rejection and offline SHA-256 handoff
are asserted against the same static Program source.
This is deterministic integration evidence, not a full model
simulation or proof of dynamic MCU behavior.

## Real ReAct cache pages through Automation API (2026-11-06)

The actual `ReActOrchestrator` now publishes its existing findings
cache for read-only, authenticated loopback Automation paging. This is
not a separate cache with synthesized results: it is scoped to the
starting Ghidra Program **object identity**, revision and executable
source fingerprint, plus an opaque per-investigation run token.
Result status is captured after completion; a cancelled or unfinished
ReAct task cannot be represented as a completed analysis. A new
investigation replaces the previous in-memory read-only snapshot;
stale pages are rejected. Mutable relevance changes and concurrent
writes are serialized with read-only page capture.

Switching the live CodeBrowser to a different Program invalidates the
previous Program's published ReAct evidence, even when its source SHA
and revision remain unchanged. Returning to the original Program does
not revive an old run. This protects against mixed evidence when an
in-flight ReAct task could continue while the GUI switches programs.
Disposal of the plugin also invalidates the current Program entry.
A real two-Program CodeBrowser/Xvfb synthetic regression verifies
this behavior. Invalidation does not cancel a model task, so it is not
an execution or rollback guarantee.

The CLI's explicit `agentic-checkpoint --output` creates a local
mode-0600, SHA-256-identified evidence handoff from a coherent sequence
of retained pages. It is not an automatic background worker, an LLM
session restart, a full transcript, an authentication signature or
permission to Apply. Verified offline pages can be browsed with
`ghidrassist-agent agentic-read --input PATH --offset 0 --limit 25`
without a Ghidra session; every page rechecks the bounded file and
SHA-256 and retains incomplete-source counters. The complete flag only describes the source
coverage **within the retained cache** and the ReAct outcome; it
does not prove comprehensive analysis of a firmware image.

## 2026-11-27 — detached findings cannot mutate active page revisions

The public `getAllFindings()` method returns a new list, but its
`Finding` elements remain mutable. Previously, an element retained by a
caller could be pruned from the relevance budget or dropped by `clear()`,
yet a subsequent `setRelevance()` still advanced the live cache revision.
This falsely invalidated an otherwise unchanged GA-15 paginated evidence
receipt from the new generation or the remaining retained findings.

Cache-owned findings are now detached under the same cache lock at eviction
and reset. Score edits to detached references remain local to that object
and can no longer change live pagination revisions; score edits to retained
findings still advance the revision and reject stale page stitching.
The pure-Java 21 budget regression exercises both eviction and reset,
plus the positive retained-finding control. This is an offline correctness
change, not model execution, recovered omitted evidence, or an extension
to source-completeness guarantees. Full Java 25 extension and any required
real Ghidra integration are separate exact-SHA acceptance gates.

## 2026-11-27 — canonical relevance ranking across host locales

The retained evidence score is a bounded 0–10 field, regardless of
whether a score comes from automatic tool-output extraction or from
the legacy public `Finding.setRelevance` method. Public score updates
now clamp to this range before testing for an actual change: repeated
out-of-range updates with the same effective score do not invalidate
a coherent paginated snapshot, while real retained-row score changes
still advance the exact findings revision. Evicted or reset findings
remain detached as described above.

Keyword classification now uses `Locale.ROOT` rather than the host
default language; otherwise capitalized `INJECTION` and `IMPORT`
could classify differently under a Turkish UI/OS locale. Java 21
regressions require equal relevance order under Turkish and root
locales, reject ranking hijack via `Integer.MAX_VALUE`, and verify
that clamped no-ops do not cause spurious stale page errors. These
heuristics rank *retained textual findings only*: no keyword score
authenticates a tool source, MCU event or execution path.

## 2026-11-27 — evidence omissions carried into text synthesis

Version-pinned evidence pages already refuse to certify completeness when a
finding was evicted or accepted without attributable evidence/tool information.
The human/LLM-facing prompt, detailed, compact and short-summary renderers
now carry an explicit **EVIDENCE INCOMPLETE** receipt for those distinct
conditions. Retained-row ranking alone must not hide source loss that occurred
earlier in the same run. The source byte-truncation **SOURCE INCOMPLETE**
receipt remains separate and is included alongside the new receipt when both
apply. An explicit `clear()` starts a new evidence generation and resets
both receipts.

The receipt reports historical accepted-finding omissions even when the
affected row was already pruned; it is not a claim of actual firmware
execution, authenticated tool provenance or model correctness. Deterministic
Java 21 regressions check every text renderer against the paginated evidence
completeness boundary, including combined losses and fresh-generation reset.

## 2026-11-27 — retained evidence preview coverage

ReAct prompt and synthesis text are bounded presentations, not proof that
all retained findings were shown. The default top-10 prompt, configurable
detailed view and fixed top-15 summary now identify exactly how many
retained rows are displayed and how many are omitted when the preview
does not cover the whole ranked cache. A zero-item request still emits
a coverage receipt rather than appearing to have no findings.

The **PREVIEW ONLY** receipt is separate from historical accepted-finding
evictions and missing attribution (**EVIDENCE INCOMPLETE**) and from
truncated source transcript (**SOURCE INCOMPLETE**). A lossless preview
does **not** advance source revision, mark a valid full evidence page
incomplete, or grant Review/Apply permissions. The caller can retrieve
complete version-pinned pages before making completeness claims.
The Java 21 regression tests 0, partial and full presentations, changing
retained counts, cache reset, and simultaneous preview/source loss.

## 2026-12-01 — filtered tool lines and honest text-preview coverage

The GA-15 extraction heuristic discards nonblank tool lines shorter than 20
characters. Those lines may still contain decisive short MCU addresses or
register values. The cache now records this filtering as **SOURCE INCOMPLETE**
independently of the relevance budget, with a retained warning finding where
capacity permits. Blank separators are ignored without a false loss flag.
Previously issued evidence pages become stale and terminal SUCCESS cannot
claim that the filtered source was fully inspected.

Prompt views limited per fact and detailed views clipping evidence to 200
characters now disclose exactly how many displayed fields were shortened.
The default ten-entry iteration-history view reports how many of the
retained summaries were hidden; a detailed view configured without
history explicitly discloses that omission. These are **PREVIEW ONLY**
receipts: they do not mutate cache revisions or mark the underlying full
versioned page incomplete. Historical discarded source bytes, unsourced
findings and UI-only preview omissions remain separate categories.

Deterministic Java21 tests cover short hardware-like lines, blank lines,
relevance-budget eviction, revision-stale pagination, terminal-source
invalidation, field clipping, hidden iteration history and full-page
positive controls. All conclusions remain source-only; no firmware execution,
physical MC68332 state, actor authentication, Review/Apply approval or
Supervisor formal acceptance is inferred.

## 2026-12-01 — GA-15 inert textual evidence and zero-history preview

Findings and iteration summaries may contain tool-controlled Ghidra symbol
names, firmware strings and model-authored text. Previously the four text
renderers (`formatForPrompt`, `formatDetailed`, `summarize`, and
`formatIterationSummaries`) reproduced those fields as raw Markdown.
A source containing Markdown headings, HTML, link syntax, or line breaks
could visually impersonate an application-generated conclusion or inject
extra rows into the synthesis text.

Presentation-only rendering now escapes markup syntax and HTML entities,
replaces line/format controls (including bidi controls) with spaces, and
preserves the original source value in versioned `FindingsPage` receipts.
The application-owned headings, warning receipts and iteration ordinals
remain structurally distinct from untrusted source data. Source-limited
previews still disclose field/row omissions independently from accepted
source loss. Zero- or negative-limit iteration-history previews explicitly
report all hidden retained rows, including any genuine prior history
eviction/truncation, instead of returning an empty string.

Deterministic Java21 tests cover adversarial source facts, tool names,
evidence and model history, a positive complete source-page readback,
unchanged page revisions, lost-summary warnings and zero-history view
without a false source-loss flag. This is **Markdown presentation**
hardening, **not** reliable detection of malicious instructions in source
text, authentication of tool origins, firmware execution, physical MCU
state, model correctness or Review/Apply approval. GA-15 remains PARTIAL.

## 2026-12-13 — sealed Agentic pagination receipts

`FindingsCache.FindingsPage`, `FindingsCache.IterationPage`,
`AgenticEvidenceRegistry.EvidencePage`, and
`AgenticEvidenceRegistry.HistoryPage` remain public immutable read surfaces
with the same accessor names and JSON field names, but their constructors are
now private. Only the synchronized cache/registry paths can issue page
coordinates, retained/omitted counters, run state, whole-source completeness
and Program/run binding receipts.

This closes a construction-integrity gap in which external in-process code
could instantiate a record that looked like a terminal `complete=true` Agentic
receipt without passing through Program identity, run-token, source-revision
or retained-source checks. The sealed classes preserve record-style value
equality/hash behavior for repeated reads of the same generation. Internal
constructors also reject contradictory page geometry, impossible history
ordinals and visible whole-source/terminal-state contradictions.

The change does not authenticate model/tool authorship, make `SUCCESS` proof of
firmware execution, recover omitted evidence, resume an LLM session, or grant
Review/Apply authority. Automation API remains local, Bearer-authenticated and
read-only; this is construction integrity for receipts already produced by the
existing evidence fences.
