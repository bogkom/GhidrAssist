# GA-08 / GA-13 formal acceptance — safe naming and operation provenance

This file is an acceptance trigger, not a feature implementation. Changing it
forces the complete GA-08/13 acceptance set below to execute on one exact pull
request HEAD. GA-08 and GA-13 may be marked DONE only after every named
workflow is SUCCESS on the same SHA, review has no unresolved findings, and
the result is merged without weakening the tested fail-closed contracts.

## Acceptance criteria

GA-08 roadmap criterion:

> Collision-safe preview, preserve user labels/types/storage, stale/conflict
> refusal, explicit consent, native Undo/Redo; A-register activity does not
> identify a decompiler HighVariable.

GA-13 roadmap criterion:

> Check actual Ghidra 12.1.4 SourceType API; retain rationale and Undo.

## Required invariants

1. **Naming proposals remain review-only until explicit approval.**
   Existing user/imported names, conflicting source names, global collisions,
   contradictory PCs and weak evidence do not become Apply-ready names.

2. **A-register role evidence is not a variable identity.**
   Static register activity may suggest a role but never automatically names a
   decompiler HighVariable, parameter or local variable.

3. **Pointer-variable Apply is exact and transactional.**
   Explicit approval is bound to the exact Function DB variable identity,
   pointer datatype and storage. Stale revision/identity, ABI-auto/forced
   parameters, collisions or changed storage/type fail closed.

4. **Native Undo/Redo is part of the accepted operation.**
   Genuine Ghidra 12.1.4 tests must show Apply, Undo and Redo move the approved
   function/pointer change and its receipt consistently.

5. **SourceType is classification, not authenticated authorship.**
   Production audit reads the actual Ghidra Symbol/Function SourceType API.
   USER_DEFINED, ANALYSIS and IMPORTED never identify a verified human, AI,
   importer or script actor.

6. **Approved-operation rationale is durable and bounded.**
   Versioned Program Options receipts retain reviewed revision, import SHA
   metadata, before/after names, source-only role/register rationale and write
   sites. Corrupt, duplicate, stale or oversized receipts fail closed.

7. **Read-only audit survives a fresh Ghidra JVM.**
   A saved approved rename/variable receipt and USER_DEFINED SourceType are
   reopened from the same isolated project by a second JVM without mutation.

## Required exact-HEAD workflows

All of these must report SUCCESS for the same pull-request HEAD:

- **GA-08/13 legacy naming and pointer CSV safety**
- **Hardware pointer role proposals**
- **GA-05/08 review-only pointer variable identity and approval policy**
- **GA-05/08 real Ghidra pointer variables Review Apply Undo Redo**
- **GA-13 transactional function rename receipt integrity**
- **Hardware review provenance regression**
- **GA-13 saved function rename receipt read-only audit**
- **GA-13 real Ghidra saved rename receipt across distinct JVMs**
- **GA-13 fail-closed rename receipt codec**
- **Hardware Analysis extension integration build**

If a dependency service returns HTTP 429 before product compilation/tests, that
is infrastructure failure, not product PASS or FAIL. Only that failed job may
be retried on the unchanged exact HEAD. Any functional assertion failure
requires correction and a new exact-head acceptance run.

## Boundaries of DONE

Passing GA-08 does not allow automatic naming from static evidence and does not
turn an A-register role into a decompiler variable identity. Passing GA-13
records the origin/rationale of explicit GhidrAssist-approved operations but
does not authenticate a human/AI actor, provide an append-only history of
undone/rejected decisions, or cryptographically sign authorship. Neither
acceptance grants unrelated Apply authority or proves firmware execution,
hardware state, manual GUI or Supervisor PASS.

## 2026-12-13 — identity-bound publication for local evidence/review text exports

The Hardware UI no longer turns an `isFile()`/`exists()` check plus an
overwrite confirmation into an unrestricted `Files.writeString` call.
Markdown evidence, CFG evidence CSV, review-only naming CSV, combined
persisted rename-audit CSV, and review-provenance CSV now share one local
publication boundary.

New destinations are create-no-overwrite. Replacing an existing destination
requires an opaque single-use permit captured **before** the confirmation
dialog and bound to the normalized pathname, stable parent identity and exact
regular-file identity/metadata. A pathname that appears after preflight, a
symlink/non-regular target, a replaced inode, same-inode content/metadata
change, wrong pathname or permit reuse fails closed. Temporary text is written
and forced before publication; replacement requires an atomic same-filesystem
move. Review/naming exports additionally recheck the full current analysis
revision after all modal dialogs and after content rendering. The GA-13
combined audit continues to use its existing revision-bound snapshot around
CSV rendering.

Deterministic Java21 tests cover create-only publication, successful exact
replacement, single-use permits, wrong-path refusal, replacement-inode race,
concurrent creation of an absent slot, non-regular/symlink refusal, stale
same-inode metadata and temporary-file cleanup. This protects local
publication identity only: it is not content authentication, actor
authentication, an append-only audit journal, or Review/Apply authority.
Generic Java NIO still cannot provide an atomic compare-file-identity-and-
replace primitive, so the narrow post-check/pre-atomic-move race remains
explicitly outside this guarantee.

## 2026-12-14 — seal derived rename-audit receipts

`HardwareFunctionRenameAudit.Observation` and
`HardwareScopedVariableReceipt.Observation` remain public raw inputs, and the
persisted rename `Entry` records remain public typed data. The correlated
function/pointer `Row` and `Snapshot` result objects are no longer publicly
constructible. They are issued by the canonical `inspect(...)` pipelines
inside `ghidrassist.hardware`, which decode persisted receipts, correlate
current live names/storage/SourceType/type identity, recompute audit `State`,
sort deterministically and validate source/revision metadata.

The combined `HardwareRenameReceiptAudit.Snapshot` has a private constructor
and is created through package-local `combine(...)`; the Ghidra adapter
`HardwareRenameReceiptAuditService.capture(program)` uses that path after
checking the same Program revision and executable digest across the function
and pointer scans. External code can therefore no longer mint a ready-made
`CURRENT_APPROVED_NAME`, `TYPE_IDENTITY_CHANGED` or combined audit snapshot by
passing caller-selected live fields directly to a public derived constructor.

Public read accessors, deterministic CSV output, revision-bound before/after
render fences and record-style equality/hash/toString behavior are preserved.
Existing package-level negative tests still exercise malformed/bounded rows
and contradictory snapshot state, while new reflection guards require that
all five derived audit types have no public constructors.

This is in-process construction integrity only. Persisted receipt SHA-256
continues to detect accidental corruption rather than authenticate an actor.
The audit remains surviving-current-receipt evidence, not an append-only Undo
history, cryptographic signature, Apply authorization or proof of firmware
execution / live hardware state.
