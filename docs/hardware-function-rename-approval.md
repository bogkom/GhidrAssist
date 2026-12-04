# Hardware Analysis: reviewed, bulk-applied function names

**Stage 5, optional:** Hardware Analysis now exposes **Review names...** beside
the explicit profile selector. It uses the exact proposal snapshot produced
during the current analysis; after a Program change it refuses to act.

## What can be renamed

- Only the **user-selected MC68332 hypothesis**, never the generic CPU32
  architecture. The method does not attempt to identify the physical ECU MCU.
- Only a Ghidra-generated `FUN_...` or `SUB_...` function name with a strong
  multi-register hardware WRITE role signature.
- At least three distinct direct write instruction sites and three distinct
  hardware-register names, with no existing symbol collision.
- Proposed names include `HW_MC68332_`, the conservative role,
  `_CANDIDATE_` and the original function start address.

## Reviewed Ghidra changes

A resizable table shows per-row preflight `READY`, `NAME_COLLISION`,
`NAME_CHANGED`, `WEAK_OR_UNREVIEWED` or `INVALID` and the evidence role.
Eligible proposals are initially checked for convenience. The user can bulk
select or clear and must **explicitly approve** and confirm again.

Immediately before application, the service re-fetches every original Ghidra
Function and the complete symbol namespace **inside one Program transaction**.
Any renamed/stale function, invalid role or conflicting target aborts the
entire operation and rolls back the transaction, rather than overwriting a
user name. Ghidra **Undo** is available after a successful commit.

A new Hardware Analysis run is necessary after renaming; the evidence cache
and old CSV snapshot are invalidated. Nothing is written to the firmware
binary or connected hardware.

## Limitations

This is a compiler-checked implementation, not an assertion that the UI or
all Ghidra SymbolTable behaviors have been user-tested on a real project.
The role is still a *static candidate*; output does **not** imply execution,
reset-path reachability, a specific physical MCU or electrical CS wiring.

Local variable, argument and data-pointer renaming and full path-sensitive
interprocedural analysis remain outside this increment.

## 2026-11-03 — revision-bound final function rename approval

The reviewed naming proposal is now bound to the exact completed Analyze
snapshot: live Ghidra Program identity, modification/Undo counter, language,
original-import SHA metadata and manually selected MC68332. The GUI rechecks
the snapshot **after** the final modal confirmation; the production rename
service requires and rechecks it **before and inside** its single Ghidra
transaction, prior to changing any names. Stale, wrong-profile, cloned
program or missing receipts fail closed even if symbols retain the same name.
All previously required collision, preflight, explicit approval and Ghidra
Undo rules are preserved. Ghidra SourceType still does NOT identify whether
the previous change came from a human, script or model. Static function role
hints are not proof of executed MCU initialization or active hardware.
No user program, private firmware, or profile is modified by this code change.

## GA-05/08/13 — scoped variable Unicode identity gate (2026-12-01)

Pointer-variable receipts reject malformed UTF-16 in storage, names,
source-import metadata and typed identities: Java UTF-8 replacement otherwise
conflates distinct strings. Review observations, read-only audit observations,
public audit rows and snapshots apply the same fail-closed restriction.
Well-formed supplementary Unicode remains round-trippable and auditable.
This is source identity hygiene, not authentication of an actor, MCU execution
evidence or additional permission to bypass explicit Review/Apply/Undo.

## GA-13 — pointer receipt CSV source-loss ledger (2026-12-01)

A legitimate, verified pointer type identity can be longer than the shared
512-character read-only CSV cell budget. A shortened display cell is *not*
a complete copy of the saved Ghidra Program Options receipt. The pointer
receipt audit now counts the affected rows once each and appends an explicit
18-column `INCOMPLETE_AUDIT_SOURCE` / `EXPORT_INCOMPLETE` summary row
with the exact number of rows whose CSV source text was shortened.
The signed/unsigned state and full saved typed identity are unchanged;
the warning is not an approval or inferred actor attribution.
A fully represented audit still produces no extra marker. Native Program
revision fences apply to both cases and stale snapshots are refused.
This preserves the established read-only and Review/Apply/Undo boundaries.

## GA-13 — approved function rename receipts in the Program transaction

Prior iterations only produced read-only naming previews and Ghidra
`USER_DEFINED` function symbols. `SourceType` does **not** identify
which human, model or script initiated the change. An explicitly
user-confirmed Apply now also writes a bounded, versioned **per-function
operation receipt** into the **same Ghidra Program transaction** as
the `setName` call. Neither Analyze nor preview creates a receipt.

Receipt storage uses a dedicated Ghidra Program **Options** category,
`GhidrAssist Function Rename Receipts`, with keys
`FN_<8-digit-24-bit-entry>`. It is **Program-local**, not the user
Ghidra profile, original firmware, external file, RAG database, network
service or OAuth credentials. Fields record the original Ghidra import
SHA metadata (`UNKNOWN` if unavailable), reviewed modification number,
function entry, before/after names, static role, register evidence names
and distinct write-site count. All fields are size bounded and
deterministically encoded in `GA13-FUNCTION-RENAME-1` format.

Every selected entry is revalidated **before** writing anything.
An existing receipt at the same address refuses an additional
automatic rename instead of replacing previously retained evidence.
All changes share Ghidra's native single undoable transaction:
a failed preflight, collision, write or corrupt receipt must roll back
the whole batch. A successful Undo should restore **both** the
function name and the Program-local receipt; Redo restores both.
The new `HardwareFunctionRenameService.receipt(program,address)`
is a **read-only** accessor and rejects malformed data rather
than inventing an audit record.

The stored SHA-256 checksum detects accidental corruption or
truncation; it is **not a signature or proof of honest provenance**.
No actor identity or durable cryptographic attestation is created.
A current or later `USER_DEFINED` symbol does not prove a human
editor, execution of code, specific MC68332 behavior, or retained
permission to Apply again. Receipts may be altered by other scripts
with Program write access and are subject to Ghidra Undo/Redo and
save. This is an initial operation-level provenance subset of GA-13,
**not** the complete, tamper-proof history of arbitrary edits.

The exact-commit gate includes a Java21 source-only checksum,
version, UTF-8, source SHA, 24-bit address and evidence-limit suite;
a **real isolated synthetic Ghidra 12.1.4 PUBLIC / Java25**
`function-rename` mode tests two names, preflight rejection,
transactional receipt creation, Undo, Redo and second Undo.
The existing full extension build and unrelated hardware
regressions remain required. Tests do not use the original ECU411
Program or restart the stopped Wyse/Precision/legacy Supervisor.

## GA-13 follow-up — genuine Ghidra save/reload across JVM boundary

A transactionally stored `HardwareFunctionRenameReceipt` passed
source-only Java21 and real Ghidra **Apply/Undo/Redo** CI on PR #146.
That proves the record shares the **current Program transaction**,
but does not by itself prove recovery after process exit and restart.

A separate `receipt-restart` synthetic-only acceptance mode now
tests **two separate Java 25 / Ghidra 12.1.4 PUBLIC processes** using
the **same private synthetic Ghidra project**. The runner imports
`vectors-full.bin` and `vectors-short.bin` only once. JVM #1
creates the genuine CPU32 test function, applies a reviewed
GhidrAssist function rename and its Program Options receipt, calls
Ghidra `Program.save`, releases Program consumers and closes the
project. JVM #2 independently opens that saved project **without
reimport**, checks the renamed Ghidra Function and decodes the
versioned receipt from Program Options, then verifies that inspecting
it did not modify the Program revision.

The test requires a checked source-import SHA (or explicit UNKNOWN),
reviewed modification number, old/new names, static role and
register evidence. It asserts that the record's operation origin
still says **actor UNKNOWN**: persistence is neither authentication
nor proof of executed firmware. JSON evidence for the two processes
is stored separately; the workflow fails if either phase fails,
rather than reporting a single-process success as restart support.

This test touches synthetic/private test data only; no actual
ECU411 firmware or production Ghidra project is opened or changed.
The work remains within GitHub Actions, with the historical
Wyse/Precision and legacy Supervisor services stopped.

## 2026-11-10 — conflicting source PCs cannot approve hardware names

Conservative role proposals detect contradictory observations claiming that
one instruction PC writes two different peripheral register names in the
same function/revision. Such a function is `EVIDENCE_TOO_WEAK`, with an empty
proposed rename, and the seven-column CSV retains that refusal. Exact
repeated observations of one register at the same PC still deduplicate.
This prevents cross-snapshot contradictory source rows from reaching the
existing Review/Apply transaction gate; the live name, Program identity,
modification number, MC68332 selection, symbol collisions and receipt
persistence continue to be rechecked inside the undoable transaction.

## 2026-12-03 — explicit source loss in one-line CSV projections (GA-13)

Review provenance, saved function rename audit and typed pointer rename
audit share the same bounded CSV renderer. It intentionally replaces
CR, LF, NUL, U+2028 and U+2029 with spaces. Even short cells can thereby
lose original source spelling. The shared source-loss predicate now
counts these transformations independently of cell clipping or malformed
UTF-16 repair. Normalization alone leaves the existing safe one-line
cell content and does not append a misleading per-cell SOURCE_TRUNCATED
suffix. Each affected row is counted once in TRUNCATED_SOURCE_ROWS
(Review) or INCOMPLETE_AUDIT_SOURCE (saved rename audit), alongside
any separate row-omission marker. Stored Options receipt bytes and the
live correlation state are unchanged; a CURRENT-approved variable can
still have an incomplete CSV projection. Formula protection is unchanged.

Java21 regressions exercise all five normalized characters across
Review and both transactional audit types, exact retained-row counts,
separate capped omissions and positive intact supplementary Unicode.
This is a read-only evidence export, never authorization to Apply or
an append-only authorship/Undo journal. GA-13 remains PARTIAL.

## Combined current receipt audit (GA-13, 2026-12-03)

The existing Hardware Analysis **Rename audit CSV...** action now defaults
to `ghidrassist-combined-rename-audit.csv`, combining surviving saved
function-name approvals and pointer-variable approvals in a single
26-column CSV. A snapshot row carries both counts, Program modification
and import SHA, including the empty inventory. Each category retains its
own receipt identity, reviewed/current name and source classification;
typed pointer rows additionally retain variable kind/ordinal/storage,
type and first-use identity. Function rows retain role/register/write-site
evidence. The previous separate function and pointer audit service APIs
are unchanged. This is a new combined CSV schema, not a backwards
compatible replacement for consumers of the former function-only schema.

The two inventories must agree on one live Program revision/import SHA.
A Ghidra adapter captures the exact Program object before scanning both
categories, and checks active owner/revision/language/import identity
before and after CSV rendering, including after the modal save chooser.
No fresh Analyze, profile selection or Apply permission is required for
this read-only audit. Malformed or stale categories refuse the whole
combined export. Existing CSV quoting/formula protection and counted
source-text loss markers apply; original typed Options receipts are
unchanged. Native Undo can erase a receipt; Redo can restore it. This is
NOT an append-only event journal, authenticated human/AI attribution or
authorization to replay Apply.

Deterministic Java21 tests cover mixed revisions, owner mismatch,
mid-render race, empty receipts, distinct keys for the same function,
typed identity divergence, CSV schema/quoting/source-loss. The existing
isolated two-JVM test saves one function and two typed pointer approvals,
checks pointer Undo/Redo and stale export refusal, and reopens the same
saved Program to verify all three receipt rows without mutation. No
manual GUI PASS is claimed. GA-13 remains PARTIAL.
