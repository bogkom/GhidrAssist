# GA-15 formal acceptance — bounded Agentic evidence and policy

This file is an acceptance trigger, not a feature implementation. Changing it
forces the complete GA-15 acceptance set below to execute on one exact pull
request HEAD. GA-15 may be marked DONE only after every named workflow is
SUCCESS on the same SHA, review has no unresolved findings, and the result is
merged without weakening the tested fail-closed contracts.

## Acceptance criterion

GA-15 roadmap criterion:

> Don't duplicate existing tools; budget/policy evidence regression.

## Required invariants

1. **Findings and source evidence are bounded and loss-aware.**
   Tool text, facts, evidence fields, retained findings and page sizes have
   explicit limits. Truncation, filtering, malformed input, missing attribution
   and relevance-budget eviction remain explicit source/evidence loss. Terminal
   SUCCESS must never launder an incomplete source into a complete result.
   A displayed ReAct result may claim a complete evidence source only from one
   cache-owned atomic snapshot containing findings, iteration history and the
   completeness flag from the same monotone revision. The public result builder
   remains incomplete by default and cannot mint that certification.

2. **Pagination cannot stitch different analysis generations.**
   Findings and iteration-history pages are bound to one monotone evidence
   revision. Non-initial pages require the exact run, Program revision, imported
   binary SHA and source revision; stale cursors or replacement runs fail
   closed. Page completeness remains distinct from whole-source completeness.

3. **Tool budgets and policy are run-local.**
   Tool-count/budget terminal states remain terminal and cannot be promoted by
   late provider callbacks. A new run receives a fresh bounded policy; prior
   run policy or tool authority is not inherited.

4. **Cancellation and Program switches invalidate the old run.**
   Cancellation is bound to the exact active run. Replacing a run or switching
   Programs cancels/invalidates old evidence, and delayed model/provider
   callbacks cannot resurrect or overwrite the replacement generation.

5. **Agentic orchestration reuses existing Ghidra tools.**
   Genuine isolated tests exercise an existing native read-only Ghidra tool
   through ReAct, authenticated Automation JSON-RPC and the CLI handoff. This
   path does not create independent Apply authority or duplicate the underlying
   analysis semantics.

6. **Offline checkpoints and iteration history are evidence, not execution
   authority.**
   Persisted findings/history are revision-bound, bounded and independently
   verifiable after CodeBrowser exit. Local Agentic review/checkpoint/binding
   JSON is decoded as strict UTF-8 and passes the same shared streaming
   structural preflight as Automation RPC before Gson tree construction or
   recursive canonicalization: at most 64 object/array levels, no duplicate
   decoded object keys, no trailing JSON, no malformed UTF-16 strings and no
   oversized numeric tokens. Invalid bytes or ambiguous/unbounded structure
   cannot be normalized into a different artifact. These files do not restore
   model state, grant
   tool access, authorize Apply, or by themselves prove a complete new run.

7. **The accepted path includes genuine Ghidra 12.1.4 and the full extension
   build.**
   Program identity/revision guards and source completeness are exercised in
   an isolated real Ghidra Program, and the exact HEAD must compile as the
   installable Java 25 extension.

## Required exact-HEAD workflows

All of these must report SUCCESS for the same pull-request HEAD:

- **GA-15 bounded agent findings and context regressions**
- **GA-12/15 complete checkpoints and versioned Agentic findings pages**
- **GA-12/15 real ReAct evidence pages and explicit local checkpoint**
- **GA-12/15 real Ghidra Program Agentic read-only evidence bridge**
- **GA-15/18 running ReAct cancel, Program switch and late callback E2E**
- **GA-15/18 real ReAct Ghidra tool through JSON-RPC and CLI**
- **Hardware Analysis extension integration build**

If a dependency service returns HTTP 429 before product compilation/tests, that
is infrastructure failure, not product PASS or FAIL. Only that failed job may
be retried on the unchanged exact HEAD. Any functional assertion failure
requires correction and a new exact-head acceptance run.

## Boundaries of DONE

Passing GA-15 establishes bounded, source-honest Agentic orchestration and
handoff on synthetic/isolated Ghidra 12.1.4. It does not prove execution of the
private ECU411 firmware, restore hidden/model state, authenticate a human or AI
actor, validate arbitrary external model output, grant Review/Apply authority,
or constitute an independent manual GUI or Supervisor PASS.
