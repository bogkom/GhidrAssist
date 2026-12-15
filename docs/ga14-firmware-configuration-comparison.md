# GA-14 — read-only firmware configuration comparison

Status: **DONE (formal acceptance 2026-12-08)** for Ghidra 12.1.4 PUBLIC.

## Version Tracking assessment

Ghidra Version Tracking is useful for **code/data correspondence** between a
source and destination Program, but it is not the authority for hardware
configuration evidence in GhidrAssist.

The Ghidra 12.1.4 source for
`AutoVersionTrackingTask` documents exact and reference correlators and then
accepts selected matches and applies markup from the source Program to the
destination Program. Source:
https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.1.4_build/Ghidra/Features/VersionTracking/src/main/java/ghidra/feature/vt/gui/actions/AutoVersionTrackingTask.java

Therefore GA-14 does **not** invoke Auto Version Tracking automatically and does
not interpret a VT association as proof that an MMIO write, RESET path, VBR or
chip-select state executes. VT can later be offered as an optional investigator
aid for function correspondence; GA-14 configuration claims remain derived
from each Program's independently analyzed, source-bound hardware evidence.

## Implemented comparison contract

The first tranche compares two explicitly selected **MC68332** Analyze results.
The operator workflow is:

1. Open firmware A in CodeBrowser, select the explicit MC68332 profile and run
   Hardware Analyze.
2. Choose **Set diff baseline**. GhidrAssist detaches immutable comparison
   evidence; it keeps no Program object and gains no write authority.
3. Open firmware B, again select MC68332 and run Analyze.
4. Choose **Compare firmware...** to view the read-only source-evidence delta.

The comparison requires canonical 64-hex-character Ghidra executable SHA-256
metadata on each side and the same Ghidra language. The SHA is recorded as
**original import metadata**; it is not represented as a digest of later edits
to the Ghidra Program database. Program modification numbers are retained
separately.

### Register / peripheral evidence

The comparison consumes the already deduplicated
`HardwareStartupEvidenceMerge` Listing + CFG/P-code rows. It never parses
Markdown or CSV back into trusted evidence.

For a register name that resolves through the canonical MC68332 profile, the
semantic comparison identity is the **canonical register definition**, not one
specific MM0/MM1 alias address. The observed alias address is retained inside
the source evidence. Therefore a firmware pair that targets SYPCR through MM0
on one side and MM1 on the other produces one visible
`AMBIGUOUS_SOURCE_CHANGE`, not two misleading source-only register deltas and
not an exact configuration change. Exact modeled-register changes require both
sides to use the same single alias address in addition to the existing
literal/completeness/uncertainty requirements.

For legacy/unmodeled labels, no canonical alias relationship is known, so the
semantic key remains register name + candidate address. Function and
instruction addresses are retained as provenance but are not used to align
firmware versions, because code may relocate.

An `EXACT_CANDIDATE_CHANGE` is possible only when both bounded register
inventories are complete and each side has one non-uncertain **full-register**
literal candidate. Reconciled 16-bit sources retain the existing
`FULL_WORD_LITERAL_CANDIDATE` status. Exact 8-bit initialization sources such
as SYPCR and Port E/F now retain a separate
`FULL_BYTE_LITERAL_CANDIDATE` status for GA-14 comparison. This does **not**
widen the RESET/startup configuration model: `HardwareStartupConfig` still
receives a literal only for the 16-bit full-word status. Unknown widths/values,
conflicting literals, conditional source evidence, unknown pointer aliases,
truncated CFG inventories or omitted rows prevent an exact claim.

Chip-select rows are classified separately, but this tranche compares only
**source candidate CS register words**. It does not combine unrelated
CSBAR/CSOR/CSPAR writes into an active bus map and does not infer external
wiring.

### VBR evidence

MOVEC-to-VBR source candidates are taken from the revision-bound joint source
inventory. A changed VBR base is exact only when both inventories are complete
and each side has one non-uncertain candidate base. Missing, omitted, uncertain
or conflicting candidates remain ambiguous/unknown.

### Bounded output

Input and display sizes are bounded. The report retains total counts and an
explicit omitted-delta count when the display cap is reached. Absence from the
display is never interpreted as equality.

## Safety boundary

This is static comparison of independently analyzed source evidence. It does
not prove:

- instruction execution or feasible runtime branch selection;
- the first successful SIMCR write or latched MM state;
- active VBR/ISR state;
- physical chip-select windows or attached devices;
- that identical original executable SHA metadata means identical edited
  Ghidra project state;
- any Review/Apply permission.

GA-14 adds no database write path. Existing Review/Apply/Undo authorization is
unchanged.

## Post-acceptance Analyze-report revision binding

A detached comparison snapshot must describe the exact Analyze result that
produced its source evidence. `HardwareInventoryService.Report` now retains a
non-owning process-local capability receipt derived from the exact
`HardwareAnalysisRevision` object supplied to that scan, and
`HardwareFirmwareSnapshotFactory.capture(...)` requires that same revision
object again. A newly reconstructed token is rejected even when it names the
same Program object, modification number, language, original import SHA metadata
and explicit MC68332-selection state. The receipt is a weak reference to the
revision token, so retaining a report cannot itself keep that revision (and its
Program identity) alive.

Callers that need a detachable GA-14 snapshot therefore capture one revision
token before Analyze, pass it through
`HardwareInventoryService.scan(..., revision)`, retain that token while the
report is in use, and pass the same object to the snapshot factory. The
convenience `scan(...)` overload remains valid for report-only callers, but its
internally created token is intentionally not reconstructible afterward.

This closes a relabeling gap in which a stale report could otherwise be paired
with revision metadata captured from another Program or another modification of
the same Program before detachment. The real two-Program Ghidra regression
explicitly rejects both cases.

This receipt binding is deliberately separate from publication freshness.
The inventory scan checks the supplied revision both before analysis and again
after the Listing/XREF/reconciliation work, immediately before constructing the
report. Thus a Program edit that occurs after the revision-safe CFG stage but
before the rest of Analyze finishes cannot escape as a mixed-revision report.
Hardware Analyze additionally checks that the original revision is still
current for the active Program before publishing the completed result. The
snapshot fence then prevents that completed report from being re-associated
with different revision metadata afterward. A stale revision presented to the
live scan path keeps the established cancellation semantics rather than
becoming a different analysis error class.

The revision still contains Ghidra's original executable SHA metadata, not a
fresh digest of edited Program database contents. Consequently this fence does
not authenticate firmware bytes, prove execution, active MM/VBR/ISR state,
physical chip-select wiring or grant Review/Apply authority.

## Source-scoped chip-select contexts

The second tranche retains one bounded, structured
`HardwareChipSelectSourceEvidence.Source` per function when the flow analysis
has CSBAR/CSOR/CSPAR candidates. Collection happens before the Markdown detail
cap and scans the complete `HardwareDataflow.Result.snapshots`, not the
presentation-only `HardwareReportScope` list. That distinction is required
because the presentation scope intentionally omits CSPAR while a trustworthy
CS window candidate needs CSBAR/CSOR/CSPAR from the same CFG state. Display
truncation or filtering therefore cannot silently become comparison
completeness.

Each retained source is one selected function-local CFG state:
- it has one function, one source PC and one SIM MM0/MM1 base;
- its register words come from that single dataflow snapshot;
- `candidateContexts` records how many function-local snapshots were
  considered;
- invalid/overflowed sources increment an explicit omission count;
- durable CFG display restore does not reconstruct these rows from prose and
  therefore leaves the CS inventory incomplete until a fresh Analyze.

GA-14 never merges different functions, branch/source PCs or MM0/MM1 snapshots
into one window. When exactly one detached source exists on each firmware side,
the comparator can decode each side independently with the existing
`ChipSelectModel`. A full exact CS-window delta additionally requires a
single non-uncertain candidate context, all relevant CSBAR/CSOR/CSPAR words
**and the same retained SIM MM0/MM1 source base on both firmware sides**.
Identical CS words observed through different SIM bases are one
`AMBIGUOUS_SOURCE_CHANGE` for the function-local source context rather than
false equality. If the words also differ while the SIM base differs, decoded
window deltas remain ambiguous and cannot become exact. If
sequential/alternative source contexts remain, the independently decoded
windows are still useful evidence, but the delta is explicitly
`AMBIGUOUS_SOURCE_CHANGE`, not an active-map claim.

## Portable detached snapshots (post-acceptance enhancement)

The in-memory baseline can also be exported as a versioned **.ghfs** snapshot
and loaded later as a read-only comparison baseline. This removes the need to
keep firmware A open while firmware B is investigated and allows a comparison
to be repeated in a later CodeBrowser session.

The transport is deliberately narrower than a Ghidra project export:

- it contains only the detached structured GA-14 evidence already accepted by
  `HardwareFirmwareComparison.Snapshot`;
- register, VBR and source-scoped chip-select rows are emitted in one canonical
  deterministic order;
- portable format **v2** replaces the local Ghidra Program/project path with
  the neutral identity `portable-detached-evidence`; local paths are not
  hardware evidence and may expose workstation/profile information;
- canonical **v1** snapshots produced by the first portable implementation
  remain decodable only inside the package-private codec for controlled
  migration tests/tools; public `.ghfs` FileIO, UI baseline loading and
  offline comparison require privacy-preserving v2, so a historical local
  Program/project path cannot re-enter a rendered portable report;
- remaining free text is URL-safe Base64 encoded so tabs/newlines cannot create
  hidden records;
- input is bounded to 32 MiB including the checksum record, with per-line and
  per-inventory limits;
- a trailing SHA-256 covers the exact canonical transport bytes;
- decode is fail-closed for checksum mismatch, unknown versions/records,
  duplicate source identities, malformed counts, non-canonical ordering and
  every existing Snapshot invariant;
- after decoding, the file is re-encoded and must match byte-for-byte before it
  can become a baseline.

The checksum is **not a digital signature**. It does not authenticate the file
author, Ghidra project, firmware, MCU identity or runtime hardware state.
Imported snapshots retain the original executable SHA metadata, recorded
Program revision, completeness/omission counters and uncertainty flags. The
local Program path is display-only metadata and is deliberately omitted from
new v2 exports. A v2 file that attempts to carry a non-redacted Program
identity is rejected even when its checksum is recomputed. Imported snapshots
grant no Review/Apply authority and do not write to the current Program.

The UI exposes **Export diff snapshot...** for a current exact-revision
MC68332 Analyze result and **Load diff baseline...** for a local bounded
snapshot. Export rechecks the current Program/revision after the modal file
picker, so a stale Analyze result cannot be written while the chooser is open.
Loading a baseline never modifies Ghidra state; the ordinary comparator still
requires a current MC68332 Analyze result on the other side.

### Offline two-snapshot comparison

**Compare snapshots...** selects a left and right local `.ghfs` file and runs
the same `HardwareFirmwareComparison` without opening, activating or analyzing
any Ghidra Program. This is intentionally a file-only read path:

- both inputs go through one bounded `HardwareFirmwareSnapshotFileIO` loader;
- the loader rejects missing/empty/non-regular files, more than 32 MiB,
  non-ASCII transport bytes and every codec/canonicalization failure;
- the size is checked before reading and the stream is still capped while
  reading, so a file that grows after the first check cannot bypass the bound;
- the loader has no `ghidra.*` dependency and performs no file write;
- the two input files remain unchanged, and the result grants no
  Review/Apply/Undo authority;
- language/profile compatibility is still enforced by the existing comparator,
  so offline files cannot bypass the explicit MC68332/same-language contract.

The displayed offline report is prefixed by a deterministic transport receipt:
the exact SHA-256 and byte count of each `.ghfs` input. Those hashes bind the
comparison to the precise portable files that were read and are deliberately
shown separately from each snapshot's **original executable import SHA-256**.
The UI title/status use the transport hashes for the offline operation.

The receipt does not contain local filesystem paths. Public FileIO accepts
only v2 inputs, so it also cannot reconstruct a historical local Ghidra
Program/project path from a v1 snapshot. The package-private codec still
understands canonical v1 only so trusted migration code can decode and
immediately re-export it as redacted v2. The transport hashes and the embedded
snapshot checksum are integrity/provenance identifiers, not signatures or proof
of firmware origin, project authenticity, runtime execution or hardware state.

The bounded static-evidence body remains the same
`HardwareFirmwareComparison` report used for a live Analyze comparison.

## Genuine two-Program Ghidra regression

`.github/workflows/ga14-real-two-program-ghidra.yml` builds the exact-head
extension against SHA-256-pinned Ghidra 12.1.4 PUBLIC and imports two distinct
synthetic CPU32 binaries into the same isolated project. The harness writes
different synthetic SIMCR, CSBAR0 and MOVEC-to-VBR source candidates into two
separate disposable Programs, creates real Ghidra Functions, runs the
production `HardwareInventoryService.scan(..., true, ...)` independently on
both, detaches snapshots and compares them.

The regression requires:
- distinct original-import SHA metadata for the two Programs;
- exact source-word SIMCR/CSBAR and VBR-base deltas;
- exact full-byte SYPCR and PORTF0 source-candidate deltas produced through the
  same production Analyze -> detached snapshot -> comparator path;
- a decoded source-scoped CS0 candidate-window delta with source/range
  provenance; it is exact only when production evidence resolves one complete
  non-uncertain context and otherwise remains ambiguous;
- no exact context-set/active chip-select map inferred by combining functions,
  branches or MM0/MM1 contexts;
- unchanged Program modification numbers during Analyze/comparison;
- the static/runtime warning retained in the emitted diff.

No private firmware or production project is used.

## Formal acceptance

PR #472 exact HEAD `1f967d129839d02660ef2bcf88537d9cb8c44068`
completed **71/71 pull-request workflow runs with SUCCESS** and no unresolved
review threads. The focused acceptance gates were:

- `GA-14 source-safe firmware configuration diff` — run `48097149803`;
- `GA-14 real two-Program Ghidra configuration diff` — run `48097149041`;
- `Hardware Analysis extension integration build` — run `48097149280`.

PR #472 was squash-merged as
`d035a74f9ae2062e813d84737b59507c84092544`.

This satisfies the roadmap acceptance for GA-14 without weakening any
static/runtime, source-completeness or Review/Apply boundary. Future firmware
comparison improvements are enhancements, not prerequisites for the accepted
GA-14 scope.

## Post-acceptance byte-register comparison hardening

Later MC68332 source work exposed exact, source-authenticated 8-bit
initialization writes for SYPCR and Port E/F. The original GA-14 merge contract
treated every width other than 16 as `UNKNOWN_VALUE_OR_WIDTH`. Two firmware
images with different exact `MOVE.B #imm,<register>` sources could therefore
collapse to the same unknown comparison state and produce no delta.

The reconciler now distinguishes exact full-byte and full-word source literals.
GA-14 snapshots accept both exact classes, while the startup/reset
configuration analyzer intentionally accepts only the full-word class. This
preserves the original MM/CS/startup safety boundary while making detached
firmware comparison complete for the already-supported 8-bit configuration
sources. Portable snapshot format v2 does not change: register literals were
already bounded integers and remain canonical.

This enhancement still compares static candidate source values only. A changed
SYPCR/PORT literal does not prove execution, write-once acceptance, watchdog
state, physical pin direction/logic, bus-control assertion, IRQ/MODCLK state or
any live hardware behavior.

## Post-acceptance detached known-register validation

Portable snapshot checksums are corruption/integrity checks, not authenticated
provenance. After exact 8-bit source candidates were added, a re-signed
snapshot could otherwise encode a known 8-bit MC68332 register such as SYPCR
with a wider literal (for example `0x01AC`) or move that known register to a
non-canonical address while still satisfying the generic transport schema.

A detached `MC68332` snapshot now validates every **known canonical profile
register** against the same profile before comparison. Its address must equal
the register's documented MM0 or MM1 alias, and a retained literal must fit the
register's canonical width. Thus SYPCR/Port E/F bytes cannot become 16-bit
exact candidates merely because a portable file has been re-signed. Unknown
legacy labels remain accepted as conservative detached evidence so the
transport does not silently reinterpret them as documented MC68332 registers.

The portable format version remains unchanged; no width field is added because
width is derived only for names that the selected canonical MC68332 profile
already knows. This validation still does not authenticate snapshot authorship
or prove source execution/live hardware state.

## Post-acceptance canonical CPU32 language binding

Detached comparison snapshots with the explicit `MC68332` profile now require
the canonical Ghidra language identifier `68000:BE:32:CPU32`. Previously the
snapshot constructor accepted any non-empty language string and comparison only
required both sides to use the same string. Two re-signed portable files could
therefore agree on an unrelated processor language while still claiming the
MC68332 profile.

The language/profile pair is now validated at snapshot construction, including
portable decode after checksum recomputation. A re-signed snapshot that changes
CPU32 to another language is rejected before evidence comparison. This is a
schema/provenance consistency check only: it does not authenticate snapshot
authorship, recompute the imported executable SHA-256, or prove that any static
source candidate executed on hardware.

## Post-acceptance canonical known-register names

Known MC68332 register labels in detached snapshots are now normalized through
the selected canonical profile before duplicate detection and comparison.
Profile lookup is deliberately case-insensitive, so a re-signed row such as
`sypcr` or `sYpCr` refers to the same modeled register as `SYPCR`; it must
not become a separate comparison identity.

In-memory callers therefore receive the canonical profile name, and a portable
snapshot that re-signs a known register under non-canonical case is rejected by
the codec's canonical round-trip check. Case variants that collapse onto the
same function/PC/address identity are also rejected as duplicate source
observations after normalization.

Unknown legacy/unmodeled labels remain accepted and retain their original text,
so this hardening does not reinterpret arbitrary historical names as documented
MC68332 registers. It only prevents spelling variants of registers already
known by the selected profile from fabricating source-only deltas.

## Post-acceptance unmodeled-register exactness fence

Detached snapshots intentionally continue to accept bounded legacy/unmodeled
register labels for transport compatibility. Such rows are still compared by
their retained name + address and can produce a visible source-evidence delta,
but they can no longer qualify for `EXACT_CANDIDATE_CHANGE`.

Exact register deltas now require that the register name resolves through the
selected canonical MC68332 profile. This is necessary because an unmodeled
label has no trusted profile width, canonical alias set or documented hardware
semantics. Even one clean literal on each complete snapshot therefore remains
`AMBIGUOUS_SOURCE_CHANGE` and is rendered with
`[UNMODELED_REGISTER]` evidence.

Known profile-backed registers retain the existing exact behavior when all
other completeness/uncertainty requirements are satisfied. Portable v2
snapshots remain format-compatible: legacy labels round-trip unchanged, but
decode -> compare cannot promote their re-signed literals into exact modeled
MC68332 configuration changes.

## Post-acceptance register-delta kind semantics

GA-14 delta kinds now reflect the current source model rather than the original
16-bit-only implementation. A profile-backed non-chip-select register is
reported as `PERIPHERAL_REGISTER`, which covers both exact byte sources such
as SYPCR/Port E/F and modeled word registers. It is no longer mislabeled
`PERIPHERAL_WORD`.

A detached row whose name does not resolve through the canonical MC68332
profile is reported as `UNMODELED_REGISTER_SOURCE`. This remains a visible,
bounded static source delta and preserves legacy snapshot compatibility, but
does not imply a modeled peripheral width, canonical register semantics or
hardware state. Combined with the exactness fence, such rows remain ambiguous.

Chip-select register words retain `CHIP_SELECT_WORD`, source-scoped decoded
chip-select windows retain `CHIP_SELECT_WINDOW`, and VBR evidence retains
`VBR_BASE`. The portable snapshot format stores source observations rather
than report `Kind`, so no transport-version change is required.

## Post-acceptance canonical source-width fence

Detached GA-14 comparison now keeps the width semantics from the live
Listing/CFG merge when deciding whether a modeled MC68332 register source may
be promoted to an exact candidate. A complete source literal is not sufficient
by itself: the source width must also equal the canonical width in the selected
MC68332 profile.

For example, a 16-bit source write to the 8-bit SYPCR address with literal
`0x00AC` is still retained as source evidence, but it is marked uncertain
when the detached snapshot is created. It therefore cannot produce an
`EXACT_CANDIDATE_CHANGE`, even though the numeric value fits in eight bits.
The same rule applies in the opposite direction. The current MC68332 profile
contains modeled 8-bit and 16-bit registers; the width fence is generic enough
to remain fail-closed if wider modeled registers are added later. Correct 8-bit
Port E/F/SYPCR and 16-bit SIMCR/SYNCR/PICR/PITR sources remain exact candidates
when the rest of the bounded evidence is complete.

Legacy/unmodeled register labels remain backward compatible: their literal
source values are retained, but they are already classified as unmodeled and
cannot become modeled exact configuration changes. The portable snapshot v2
format therefore does not need a transport-version change for this fence.

This is still static source comparison only. Width agreement does not prove
instruction execution, accepted writes, active SIMCR/MM, watchdog state,
physical pin state, VBR/ISR state or chip-select wiring.

## Post-acceptance MM0/MM1 register-identity fence

Known MC68332 profile registers have two documented SIM mappings under the MM
selection. Detached evidence must not reinterpret those two valid addresses as
two independent hardware registers. GA-14 now groups modeled register evidence
by the canonical register name and keeps the observed MM0/MM1 address set as
part of the source evidence.

This has three fail-closed consequences:

- the same literal seen through different aliases on the two firmware sides is
  one ambiguous alias/source change, not a left-only plus right-only pair;
- an exact candidate change requires one alias per side and the same alias on
  both sides;
- one source function/PC cannot claim both aliases for the same modeled
  register as two separate exact destinations; such a detached snapshot is
  rejected as a duplicate source observation.

Multiple different source PCs may legitimately contain candidates for both
aliases. They remain visible as one modeled-register evidence group with both
addresses and therefore cannot become exact. Unknown/unmodeled labels keep
their historical name+address identity because no trusted profile relation
exists for them.

This is source-identity hardening only. An MM0/MM1 source address does not prove
which SIM map is active, which write executed first, whether SIMCR/MM latched,
or any runtime hardware state.

## Post-acceptance chip-select SIM-base fence

Source-scoped chip-select contexts retain the SIM base at which their
CSBAR/CSOR/CSPAR words were observed. That MM0/MM1 base is part of the static
source provenance and cannot be discarded merely because the register words
match.

GA-14 therefore requires equal `simBase` values before a single-context
chip-select comparison can be exact. MM0 on one side and MM1 on the other is
reported as ambiguous source-context change even when all retained CS words
are identical. When the words differ as well, decoded CS-window rows remain
ambiguous because the source mapping changed at the same time.

This fence does not decide which SIM map is active. It specifically prevents
the detached comparator from turning an unknown MM mapping transition into
either false equality or an exact physical chip-select change.

## Post-acceptance single-source exactness fence

`EXACT_CANDIDATE_CHANGE` now requires exactly one retained non-uncertain
source observation on each firmware side for modeled register and VBR
comparisons. Previously, several independent source PCs carrying the same
literal/base collapsed to one value set and could still satisfy the exactness
predicate.

Multiple same-value register writes or multiple same-base MOVEC-to-VBR sources
remain visible source evidence but are classified as
`AMBIGUOUS_SOURCE_CHANGE` whenever the compared candidate differs. This does
not require function/PC equality across firmware versions and therefore still
allows code relocation; it only prevents source multiplicity from being
silently discarded when claiming exactness.

This remains static source comparison only. One retained source per side does
not prove execution, accepted writes, active VBR, ISR state, active MM mapping
or hardware behavior.

## Post-acceptance CPU32 source-alignment fence

Detached MC68332 snapshots are bound to Ghidra language `68000:BE:32:CPU32`.
The source function entry and instruction PC retained by register, VBR and
chip-select evidence must therefore be valid even CPU32 code addresses.
Portable decode now rejects a re-signed snapshot that places any of those
source identities at an odd address, even when the checksum and all other
schema fields are valid.

This alignment fence applies only to code/source provenance. It deliberately
does **not** require peripheral register addresses to be even: modeled byte
registers such as SYPCR and Port E/F legitimately occupy odd MMIO addresses.
It also does not add a new alignment claim for a candidate VBR table base.

The check is schema/provenance hardening only. An even source PC does not
prove instruction execution, accepted writes, active VBR/ISR state, active
SIM mapping or physical hardware behavior.

## Post-acceptance source-multiplicity equality fence

Detached source evidence is not semantically identical merely because all
retained observations collapse to the same register literal/address or VBR
base. Register and VBR equality now includes the retained source count.

A one-source snapshot compared with two independent same-value source PCs
therefore produces one `AMBIGUOUS_SOURCE_CHANGE` with the actual left/right
source counts instead of disappearing as 'no change'. Chip-select contexts
already had the equivalent multiplicity fence through the context-list size
checks.

This records a change in static evidence density, not runtime execution.
Additional identical source instructions do not prove that more writes or
MOVEC operations execute, nor do they establish active MM/VBR/ISR state.

## Post-acceptance incomplete-inventory equality fence

Observed equality no longer overrides bounded-source incompleteness. For
register and VBR evidence, `UNKNOWN_DUE_TO_INCOMPLETE_SOURCE` is evaluated
before literal/base semantic equality. Two identical retained values therefore
cannot be reported as unchanged when either side says its source inventory is
incomplete.

If the register inventory is empty while either side is incomplete, the
comparison emits one explicit `SOURCE_INVENTORY_STATUS / REGISTER_SOURCE_INVENTORY`
UNKNOWN row rather than rendering `no candidate configuration delta`. VBR
already has a single semantic channel, so an empty incomplete VBR scan emits
the existing `VBR_BASE` UNKNOWN row. Chip-select had this ordering already.

This is a completeness fence, not evidence that an omitted source actually
changes configuration. UNKNOWN means the bounded detached evidence is
insufficient to claim equality.

## Post-acceptance detached observation-state consistency fence

Portable detached observations must no longer contain internally contradictory
state. A register row that says `write=false` cannot simultaneously carry a
literal candidate; that literal was previously accepted by decode but then
silently ignored by comparison. Reference-only rows remain representable with
`literal=null`, and unknown writes remain representable as write rows without
a literal.

Likewise, a VBR observation with an unknown table base must be explicitly
`uncertain=true`. Production MOVEC extraction already guarantees this whenever
the table state is not `TABLE_BYTES_CANDIDATE`; portable decode now enforces
the same invariant after checksum recomputation.

These are detached evidence-consistency checks only. They do not promote a
literal/base into execution, accepted writes, active VBR/ISR state or any
hardware behavior.

## Post-acceptance source-quality composition fence

Detached equality now preserves more than the final candidate value set.
Register evidence tracks retained write/reference counts and the number of
uncertain source rows. VBR evidence tracks uncertain rows and rows whose table
base remains unknown. These quality counts participate in semantic equality
and are shown in the evidence text.

Therefore a reference-only register source and an unknown write at the same
register/address are not equivalent, and changing one of two VBR sources from
a known uncertain base to an unknown-base source remains visible even when the
remaining base set and total source count are unchanged.

This describes source-evidence quality only. More writes, fewer uncertain
sources or a known base do not prove execution, accepted writes, active VBR,
ISR activity or physical hardware state.

## Post-acceptance per-value source-quality fence

Detached equality now preserves **which retained value** owns each source and
uncertainty contribution, not only the global source-quality totals.

For modeled/unmodeled register evidence the comparator retains, per literal
candidate, its source multiplicity and uncertain-source multiplicity. It also
keeps reference-only and unknown-write quality separate. Therefore snapshots
such as `A,A,B` versus `A,B,B`, or "A uncertain / B certain" versus
"A certain / B uncertain", no longer collapse merely because the overall
source count, value set and global uncertain count are equal.

VBR comparison applies the same rule per retained table-base candidate. Moving
one uncertain MOVEC source from base A to base B, or redistributing repeated
same-base sources between A and B, remains a visible
`AMBIGUOUS_SOURCE_CHANGE` even when the final base set and global counters
match.

This is source-provenance composition only. Per-value multiplicity or certainty
does not establish execution, accepted writes, active VBR/ISR state, active MM
mapping or hardware behavior.

## Post-acceptance comparison-report receipt integrity

The public `HardwareFirmwareComparison.Report` receipt is self-validating.
Its `sameOriginalExecutableSha` flag must match the two retained snapshot SHA
values, and the five classification totals must equal the displayed delta rows
plus `omittedDeltas`. A nonzero omitted count is valid only when the bounded
display page is actually full at `MAX_DELTA_ROWS`.

Displayed state counts must remain covered by their corresponding total
counters, so a manually constructed report cannot claim hidden exact,
ambiguous, source-only or incomplete changes without the matching retained or
explicitly omitted evidence. Comparator-generated reports keep the same output
schema and behavior.

This integrity check composes with the per-value source-quality fence: receipt
self-consistency does not collapse literal/base multiplicity or uncertainty
ownership. The receipt still represents static source comparison only and does
not prove execution, active MM/VBR/ISR state, physical hardware state or
Review/Apply authority.

### Live register-source receipt fence

The source-safe comparison path validates CPU32 source identity before a live
Listing/CFG observation can become a detached register row. Function entries
and instruction PCs must be even, the instruction PC cannot precede its
function entry, and reference-only observations cannot carry a literal.

The reconciled public row is also self-validating. It requires at least one
retained source kind and checks that `REFERENCE_ONLY`,
`FULL_BYTE_LITERAL_CANDIDATE`, `FULL_WORD_LITERAL_CANDIDATE`,
`UNKNOWN_VALUE_OR_WIDTH`, and `CONFLICTING_EVIDENCE` agree with the
write flag, width, literal and uncertainty fields. A caller therefore cannot
bypass the live-observation fence by manually constructing a contradictory
row and feeding it toward detached snapshot creation.

These are CPU32 static-source integrity checks only. They do not prove that a
source instruction executes, that a write is accepted, or that any peripheral,
SIMCR/MM, VBR/ISR or chip-select state is active.

### Public delta classification/source-count receipt fence

The public `HardwareFirmwareComparison.Delta` receipt now validates that its
classification agrees with its retained source counts. Exact and ambiguous
changes require at least one source on both sides; `SOURCE_ONLY_LEFT` requires
a nonzero left count and zero right count, and `SOURCE_ONLY_RIGHT` requires the
mirror image. `UNKNOWN_DUE_TO_INCOMPLETE_SOURCE` may still carry zero retained
rows on either side because bounded incompleteness can be known even when no
row survived the retained page.

The synthetic `SOURCE_INVENTORY_STATUS` channel is restricted to the canonical
`REGISTER_SOURCE_INVENTORY` identity and the incomplete-source UNKNOWN state.
An `UNMODELED_REGISTER_SOURCE` can never claim
`EXACT_CANDIDATE_CHANGE`, because exactness requires a modeled MC68332
register definition.

These checks harden report-receipt self-consistency only. They do not upgrade a
source count into execution evidence, prove an accepted write, establish active
MM/VBR/ISR/chip-select state, or authorize Review/Apply.

### Offline snapshot no-follow / stable-file read fence

The local `.ghfs` reader now treats the snapshot pathname as an untrusted file
boundary. It reads `BasicFileAttributes` with `NOFOLLOW_LINKS`, requires a real
regular file and a non-null provider file identity, then opens the same pathname
through a read-only `SeekableByteChannel` with `NOFOLLOW_LINKS`. The bounded
bytes are consumed from that one open channel.

After the read, the pathname is revalidated with no-follow attributes. The
provider `fileKey`, byte size and modification time must still match the
pre-read receipt. A symlink, directory, replacement file or ordinary
stat/open/read path swap therefore fails closed instead of silently comparing a
different local artifact. A hard link to the same regular inode remains valid.

This fence authenticates only which local snapshot bytes were consumed. The
existing transport SHA-256 remains a byte-identity receipt, not a signature;
none of these checks authenticate firmware origin, operator identity, Ghidra
project state or physical MCU behavior.

### Non-forgeable offline transport receipt construction

`HardwareFirmwareSnapshotFileIO.Loaded` and `.Pair` remain public read-only
result types, but their constructors are now private to the enclosing FileIO
implementation. Callers can still inspect `snapshot()`, `transportSha256()`,
`byteCount()`, `left()`, `right()`, `report()` and `render()`, but cannot
manufacture a transport SHA/byte-count receipt or a file-comparison pair
without going through `loadDetailed()` / `compare()`.

This composes with the no-follow stable-file read fence: the transport receipt
is created only after an actual bounded file read and canonical snapshot
decode, and the pair is created only after the comparator has consumed those
exact decoded snapshot objects. The transport digest is still not a signature
and does not authenticate firmware, operator identity or hardware state.

### Atomic no-follow portable snapshot export

The GUI no longer writes `.ghfs` snapshots with a direct `Files.writeString`
to the final pathname. `HardwareFirmwareSnapshotFileIO.save(...)` encodes the
snapshot canonically, writes the complete bytes to a uniquely named
same-directory temporary file, and forces the file contents before publication.

For a new destination, publication uses an exclusive hard link from the
complete temporary inode; a concurrently created destination cannot be
overwritten. For an explicitly confirmed replacement, the destination must be
a regular non-symlink file and publication requires `ATOMIC_MOVE` with
`REPLACE_EXISTING`. If the filesystem cannot provide the required atomic
replace primitive, export fails closed rather than falling back to a
truncate-in-place write. A final-component symlink is refused even when the
user approved replacement, so its target is never followed or modified.

After publication the existing hardened loader reopens the final artifact and
returns a sealed `Loaded` transport receipt. The byte count and SHA-256 must
match the exact encoded bytes. This still authenticates only the local
transport artifact; it does not sign firmware, prove execution or authorize
Review/Apply.

### Stable export-parent identity fence

The atomic `.ghfs` publisher now binds the named destination directory to the
`BasicFileAttributes.fileKey()` **and directory creation time** observed before temporary-file creation.
After the private temp inode is fully written/fsynced, immediately before
publication, immediately after publication and again after receipt reload,
the named parent path must still resolve to the same non-symlink directory
identity. A rename-and-replace of the parent path therefore fails closed
instead of accepting an export through a newly resolved directory.

Cleanup is identity-aware as well. Temporary or just-published paths are
deleted only when their current non-symlink regular-file `fileKey`, creation
time and byte size still match the file created by this publication. This avoids
assuming that a filesystem inode/fileKey can never be reused after deletion. If an attacker or concurrent
process replaces that pathname, cleanup leaves the foreign replacement
untouched.

This is a pathname-identity fence, not a claim that Java NIO provides a
portable POSIX `dir_fd` anchor. A directory can still be renamed after an
entry operation; such a change is detected and the export is not accepted.
The transport SHA-256 remains a local byte receipt, not firmware or operator
authentication, and no Review/Apply authority is added.

## Sealed snapshot receipts

`HardwareFirmwareComparison.Snapshot` is a public immutable read surface but
not a public construction surface. Its constructor is private. New live
snapshots are sealed only by `HardwareFirmwareSnapshotFactory`, which derives
them from one completed MC68332 Hardware Analyze result and revision metadata;
portable snapshots are reconstructed only by
`HardwareFirmwareSnapshotCodec.decode`, which revalidates the bounded
canonical transport before sealing the object.

This mirrors the already sealed comparison `Report` and FileIO transport
receipts: a caller cannot wrap arbitrary hand-built register/VBR/chip-select
observations in a self-consistent-looking Snapshot and then feed that fabricated
receipt directly to the comparator. Snapshot accessors remain public and
read-only. SHA-256 is still transport/import identity, not authorship or runtime
hardware proof.

## Offline decode boundary

Portable snapshot encoding remains public because the Hardware UI exports a
detached `.ghfs` representation. Decoding is intentionally package-private.
Production imports must pass through
`HardwareFirmwareSnapshotFileIO.loadDetailed/load/compare`, which bind the
bytes to one bounded no-follow read plus stable file identity before the codec
is allowed to reconstruct a sealed Snapshot.

This prevents callers outside `ghidrassist.hardware` from bypassing the
FileIO transport receipt by feeding an arbitrary in-memory string directly to
the codec. FileIO additionally requires the privacy-preserving v2 magic before
decoding. The codec still understands canonical v1 internally for controlled
migration, performs canonical version/checksum/schema validation, and any
re-export upgrades that evidence to v2. These checks are transport structure
and privacy boundaries rather than file authorship proof.

## Post-acceptance same-executable exactness fence

A comparison can retain different static source evidence even when both
snapshots carry the same original executable SHA-256. That situation can arise
from different Ghidra analysis states, source recovery, project revisions or
other analysis-side changes; the import SHA is not a digest of the edited
Program database.

Therefore `sameOriginalExecutableSha=true` now globally withholds
`EXACT_CANDIDATE_CHANGE`. Any register, VBR or chip-select delta that would
otherwise satisfy every exact source-quality condition is downgraded to
`AMBIGUOUS_SOURCE_CHANGE` when both snapshots identify the same original
executable. Source-only and incomplete-source classifications remain unchanged.

This does not declare same-SHA snapshots equivalent. Differences remain
visible and bounded in the report, but they are described as analysis/source
divergence rather than as an exact firmware candidate change. Distinct original
executable SHA-256 values are a necessary, not sufficient, condition for exact
candidate classification; all existing completeness, multiplicity, alias,
width and uncertainty fences still apply.

### Sealed snapshot receipt equality

A sealed `Snapshot` now has value equality and a matching hash code across all
retained receipt fields: Program identity, original executable SHA-256, CPU32
language/profile, Program revision, canonical register/VBR/chip-select rows,
inventory-completeness flags and omitted-source counters. This makes
`Report.equals/hashCode` genuinely value-based after canonical snapshot
decode instead of depending on JVM object identity.

This receipt equality is intentionally stricter than hardware-evidence
comparison. A live snapshot that still carries a local Ghidra Program path is
not equal to its privacy-redacted v2 portable snapshot, even though
`compare(...)` may correctly report no hardware-evidence delta. No
`Snapshot.toString()` surface is added, so this change does not create a new
path-bearing logging representation.

### Portable FileIO receipt equality

The sealed FileIO read surfaces now extend the same value contract through the
transport boundary. Two independent `loadDetailed()` calls over identical
canonical bytes produce equal `Loaded` receipts with matching hash codes, and
two independent `compare()` calls over the same pair of `.ghfs` inputs
produce equal `Pair` receipts. Equality covers the decoded sealed Snapshot,
transport SHA-256 and byte count for `Loaded`, and both Loaded receipts plus
the sealed comparison Report for `Pair`.

This does not weaken provenance binding. The private `Pair` constructor still
requires its Report to reference the exact Snapshot objects held by the two
Loaded inputs; value-equivalent Snapshots from a different read cannot be
substituted. No path field or `toString()` surface is added to either transport
receipt.

### Replacement destination identity and rollback

`save(..., replaceExisting=true)` now binds replacement permission to the exact
regular destination observed before temporary-file preparation. Existing targets
retain `fileKey + creationTime + lastModifiedTime + size`; that identity must
still match immediately before publication. If the destination was absent at
preflight it remains create-no-overwrite even when replacement permission was
requested, so a file that appears concurrently is never silently replaced.

For an existing target, export first creates a private same-directory hard-link
backup of the validated old inode. The new canonical snapshot is then published
with the existing atomic same-filesystem replace. The backup is deleted only
after the published bytes have passed the hardened FileIO reload and transport
SHA/size receipt check.

If post-publication verification fails, rollback atomically restores the backup
only when the parent identity is still stable and the final pathname still
resolves to the exact newly published inode. If another actor has replaced the
destination, rollback fails closed: the foreign file is not overwritten and the
old hard-link backup is retained as recovery evidence rather than deleted.
These filesystem fences do not turn transport SHA-256 into an authenticity
claim and do not widen Review/Apply authority.

### Pre-dialog replacement consent receipt

The GUI no longer converts a pathname-exists check directly into
`save(..., true)` after a confirmation dialog. For an existing target, FileIO
first issues an opaque `ReplacementPermit` that binds the normalized pathname,
the exact target file identity and the stable parent-directory identity. Only
then is the user asked to confirm replacement; the permit is passed back to
the save operation.

A target inode swap, target disappearance, parent-directory replacement or
use of the permit for another path is refused even when the user previously
clicked YES. Each permit is also atomically single-use inside the process: the
first matching replacement attempt consumes it before filesystem publication,
including a failed attempt. This prevents two concurrent callers from racing
the same pre-dialog consent receipt before either has changed the destination
inode. Initially absent paths continue through create-no-overwrite save and
never receive a synthetic replacement permit.

`ReplacementPermit` has no public constructor, path accessor or `toString()`
surface. This mechanism binds GUI consent to one local filesystem identity;
it is not an authenticity proof for snapshot content or firmware.

The FileIO boundary now enforces the same rule for every caller, not only the
Hardware Analysis GUI. New snapshots use the create-only
`save(Path, Snapshot)` overload. The legacy boolean overload remains only as
a fail-closed compatibility entry point: `false` delegates to create-only
publication and `true` is rejected. Replacing an existing snapshot therefore
requires a permit captured for that exact file and parent identity; a caller
cannot regain overwrite authority by bypassing the GUI and invoking
`save(..., true)` directly.
