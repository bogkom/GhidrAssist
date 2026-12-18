# GA-02/03 — bounded interprocedural SIMCR/MM source witnesses

This change records **one shortest deterministic source-only function chain**
for each observed transitive candidate: modeled MM source, uncertain memory
alias, and unknown control-flow/frontier. These witness paths supplement the
existing conservative `mayMm`, `unknownAlias`, `unknownControl`, `cycle`,
`limited` and `visited` flags; they **never** convert a negative bounded
search into proof of no initialization.

- Paths use canonically sorted CALL target adjacency. The shared
  `HardwareCallEffects.FunctionNode` now normalizes target identities
  at construction for both bounded CALL-effect summaries and RESET
  candidate paths; duplicate references are retained, but do not consume
  unique-node capacity. Before this extension the RESET path for a
  converging graph or a bounded subset could depend on Ghidra's reference
  enumeration order. Canonical order is NOT execution order.
- Paths use only the pre-existing canonical CALL target graph. Their
  addresses are function entries, **not** instruction PCs. Each path starts
  at the queried callee, not the caller's CALL instruction. A witness does
  not certify execution, a feasible CFG path, cross-CALL register values,
  a latched SIMCR MM bit, VBR activity, an ISR, or hardware bus mapping.
- The BFS parent tree contains one pointer per uniquely scheduled target,
  bounded by the existing 10,000-node per-source and 16,384-node batch
  budgets. Witness construction is bounded by the 32-edge traversal depth,
  plus at most one unscheduled frontier target (34 addresses total).
  No recursion, new database writes, disk serialization or authentication.
- `MM_SOURCE`, `STORE_ALIAS` and `UNKNOWN_FLOW` are observed properties
  of visited function nodes; `MISSING_TARGET` is a scheduled unrecognized
  source; `DEPTH_CUTOFF`, `NODE_CUTOFF`, `BATCH_CUTOFF` identify a
  potentially unvisited endpoint. An omitted endpoint is never labeled a
  modeled MM STORE. A wholly unresolved indirect CALL has no known chain.
- A detected cycle alone may set `unknownControl` with no `unknownWitness`;
  the `cycle=true` flag remains the authoritative source uncertainty.
  `NONE` in the presentation therefore does not negate an uncertainty flag.
  Every visible CALL row retains its original ordering and cap treatment.
- Source nodes can have multiple possible MM/alias/flow paths. Only the
  shortest canonically selected witness per category is shown. It is a
  reproducible counterexample to a closed negative claim, not a complete
  inventory of all sources.

Deterministic Java21 tests also include two independent RESET/CallEffects
lanes: reversed target and function inventory order, a convergent RESET
path and a truncated budget where a higher-address STORE remains UNKNOWN,
plus the corresponding uncapped positive control.

Deterministic Java21 tests cover converging paths, competing MM sources,
independent alias/unknown witnesses, reversed source enumeration, duplicate
targets, missing nodes, depth/node/batch limits, a cycle without source
fabrication, malformed source-witness construction and a 6,500-node wide
graph. GitHub Actions must additionally pass the complete Ghidra 12.1.4
PUBLIC / Java25 extension build and isolated synthetic headless regressions.

GA-02/03 remain PARTIAL. No original ECU411 firmware, production Ghidra
project, local profile/OAuth, or stopped Wyse/Precision/Supervisor tests.


## 2026-11-10 — independent observed UNKNOWN and skipped-frontier witnesses

The initial source report had only `unknownWitness`. When an earlier BFS
sibling reached a depth/node/batch cutoff before another queued sibling
showed `UNKNOWN_FLOW` or an absent function, that single witness could
misrepresent the **shorter actually inspected uncertainty** as an
uninspected endpoint. This did not clear the existing UNKNOWN/LIMITED
flags but obscured actionable provenance.

The report now carries **two distinct, bounded views**. The primary
`unknownWitness` selects the earliest shortest observed `UNKNOWN_FLOW`
or `MISSING_TARGET` chain whenever one exists; otherwise it retains the
first cutoff for backward-compatible clients. The independent
`frontierWitness` always retains the first canonical
`DEPTH_CUTOFF`, `NODE_CUTOFF` or `BATCH_CUTOFF` chain, even when
an observed unknown chain also exists. Each is independently typed;
malformed or self-contradictory combined evidence is rejected. BFS node
ordering plus numerically canonical adjacency makes both reproducible,
and there is no extra graph traversal or budget. A frontier chain's
last address was **not inspected as a source**. A missing target was
scheduled and checked but had no matching recognized function. Both are
static evidence only, never instructions proved to execute.

Java21 adversarial tests exercise a shallower observed unknown after an
earlier deeper depth frontier; a separately missing function after the
same cutoff; NODE cutoff plus an inspected unknown; reversed source
enumeration; cutoff-only API compatibility; two malformed summary forms
and Markdown disclosure of both paths. The existing exact-head Ghidra
12.1.4 PUBLIC Java25 build and synthetic headless Actions remain the
integration gates. GA-02/03/18 remain PARTIAL.


## 2026-11-10 — computed JSR reports use the same bounded typed chains

`HardwareIndirectMmMay` now displays all four source categories
from its existing target-rooted `HardwareInterproceduralMmEffects`
summary, rather than reducing the result to effect/unknown flags.
Its report record checks that every nonempty chain begins at the
byte-witnessed indirect target (not the caller) and rejects repeated
decoded JSR PCs. A true UNKNOWN_FLOW or checked missing function is
presented independently of an uninspected cutoff; cycles without
observed unknown nodes do not invent a chain. This remains static
candidate connectivity, with no direct/RESET/ISR edge promotion,
runtime write-order or original firmware manipulation.

The GA-01/11 co-location join also rejects overlapping decoded JSR and
MOVEC site PCs across the two otherwise individually valid source lists.
Independent Java21 tests and complete Java25 Ghidra 12.1.4 PUBLIC
synthetic headless tests remain the exact-SHA merge gates.


## 2026-11-10 — do not fabricate uninspected CALL depth frontiers

A `MAX_DEPTH` boundary in a canonical bounded BFS is an **uninspected
function horizon only if the direct CALL target has not been scheduled**.
The previous transitive SIMCR/MM analyzer flagged *every* call in a
function at the depth limit as `limited=true` and published a
`DEPTH_CUTOFF` witness, including edges back to the source function and
edges to targets already queued for inspection through another shorter
branch. This could mislabel a fully examined cycle or diamond as a truncated
source inventory.

`HardwareInterproceduralMmEffects` now checks canonical scheduled
identity before deciding whether an edge crosses the depth horizon.
Complete self-CALL and two-node cycles remain `cycle=true` and
`unknownControl=true`, **without** invented skipped functions or a
`limited` cap; convergent edges to already scheduled targets remain
bounded and complete. A genuinely new child beyond `maxDepth` still
produces a typed `DEPTH_CUTOFF` path, `limited=true` and
`unknownControl=true`. The same distinction is used by
`HardwareResetFlow` for the RESET-rooted source subset. A decoded CALL
target missing from the input graph is an observed UNKNOWN and no longer
requires a *spurious* RESET depth-cap claim merely because its edge occurs
at the depth boundary.

The generic `HardwareCallEffects` STORE/VBR solver already made this
distinction; regression now checks the same boundary semantics across the
generic, RESET and SIMCR-specific static traversals. No new CPU32
computed-call target, executed CALL/RESET, feasible CFG branch, latched MM,
active VBR/ISR, physical mapping or permission to Apply is inferred.
Analysis remains revision-local, bounded and read-only. Java21 regressions
plus full Ghidra 12.1.4 PUBLIC/Java25 synthetic integration must pass on
the final SHA. GA-01/02/03/11/18 remain PARTIAL.

## 2026-11-10 — fail-closed public CALL-site report source integrity

Source-only CALL-site SIMCR/MM reports now reject public rows with
unrooted function evidence or a claimed observed function-chain length
larger than the bounded inspected count. A missing target or a skipped
frontier endpoint is explicitly not an inspected function. A computed
CALL without a resolved target remains zero-visit UNKNOWN and cannot
inherit any invented callee STORE/alias/flow evidence. Duplicate or
out-of-order caller/PC/target rows, negative omitted-row counts, null
rows and overlong published inventories are rejected before Markdown.

This checks internal source-report consistency, not authenticity against
Program bytes or executed CALL/RESET paths. No MCU24 bus mapping, active
VBR/IRQ, actual SIMCR write, or latched MM is inferred. Java21 adverse
source regression and exact-commit full Java25/Ghidra 12.1.4 PUBLIC
synthetic CI remain required.

## 2026-11-10 — complete CPU32 U32 source-identity input gate

The generic read-only CPU32 call-effect graph, RESET trace, and SIMCR/MM source solver
now reject source function IDs, direct CALL destinations, caller IDs,
CALL instruction PCs, RESET source-evidence IDs, explicit root requests and typed witness entries
outside unsigned 32-bit address range **before** BFS or report rendering.
An address stored as a Java long is not evidence of a wider processor;
0xFFFFFFFF remains the inclusive 32-bit model boundary. This closes a
source input gap after the vector and CALL report renderer checks; a
publicly supplied >32-bit node must not be normalized into a seemingly
valid 32-bit hardware function. Selected MC68332's separate 24-bit
device gating remains unchanged, and generic CPU32 must not imply MCU24
physical address decoding. No CALL execution, RESET ordering, active
interrupt/VBR, latched SIMCR MM or physical bus mapping is inferred.
Deterministic Java21 negative and boundary tests and full Java25 Ghidra
12.1.4 PUBLIC synthetic GitHub Actions are exact-head merge gates.

## 2026-11-10 — generic RESET and transitive CALL public evidence invariants

In addition to CPU32 input-address bounds, read-only generic transitive CALL effect summaries now require observed STORE, MOVEC/VBR and UNKNOWN_FLOW source prefixes to fit inspected function counts, while missing definitions and depth/node frontiers exclude their last uninspected target. Cycle claims require at least one visited node and conservative unknown classification; bounded search cannot claim closed control flow.

The RESET static candidate report validates that every rendered hardware-source function and every function in its source-only chain was in the reported visited set; chain depth, endpoint and numeric formatting must agree, and no function is published twice as separate evidence. These checks reject contradictory public report construction, not actual Ghidra Program modification, dynamic feasibility, hardware initialization, or the physical MCU bus. Original firmware remains untouched.

## 2026-12-01 — GA-02/03 transitive SIMCR/MM public witness union

Public `HardwareInterproceduralMmEffects.Row` reports now require an
actual `MM_SOURCE` witness for each positive possible SIMCR/MM source
flag, a `STORE_ALIAS` witness for each alias flag, and a typed frontier
for every declared search cutoff. Non-cyclic UNKNOWN control flow
requires a source witness; genuine cycle-only uncertainty needs no
invented unknown CALL. For known target roots with no inspected
functions, the only valid states are explicit root `MISSING_TARGET`
or shared-batch `BATCH_CUTOFF`, not a forged closed negative.
Witness paths cannot contain duplicate function identities.

When multiple MM/alias/UNKNOWN/frontier witnesses are displayed in a
single CALL-site row, their **union** of observed function identities
must fit the same BFS visit budget, and no skipped frontier/missing
target can simultaneously masquerade as an observed source. Unresolved
indirect CALLs with no target still have zero callee witnesses and
conservative UNKNOWN, without inventing target entries. Source-only
Java21 regression covers adversarial public receipt construction,
distinct observed roots, valid missing/batch roots, real cycles and
closed controls. Exact-head full Java25 Ghidra 12.1.4 PUBLIC extension
and isolated genuine synthetic Ghidra are required before merge.

This establishes **internally consistent static possible sources**, not
execution, first SIMCR write/active MM latch, branch feasibility,
physical memory map or ISR activity. GA-02/03 remain PARTIAL.

## 2026-12-01 — GA-02/03/11 coherent shared BFS parent certificates

The public read-only transitive SIMCR/MM CALL rows and generic STORE/VBR
CALL-effect details now check that **all** their typed observed, missing and
frontier paths are compatible with one canonical BFS parent tree. A shared
function identity may not have two different parents, even if the union of
inspected identities is below the advertised visit count. For positive
visited counts, a root-only `MISSING_TARGET` or uninspected batch frontier
is contradictory: the root had to be inspected before any descendants.
Genuine zero-visit absent roots and exhausted batches remain explicitly
UNKNOWN; convergent graphs with one canonical chosen parent and source
siblings sharing a common prefix remain valid.

Two Java21 source regression suites include adversarial independent forged
certificates and legitimate controls. These integrity conditions validate
self-consistency **only**, not Program-byte authentication, a feasible
execution trace, actual RESET/ISR activity, latched SIMCR/MM or hardware
bus state. Full Java25/Ghidra 12.1.4 PUBLIC extension and isolated synthetic
headless checks remain required on the exact candidate SHA. GA-02/03/11
remain PARTIAL.

## 2026-12-03 — canonical CALL-site inventory and shared batch receipts

Identical caller/function-entry, CALL-PC and target observations are
normalized before priority selection and the display cap. Repeated source
references cannot inflate omitted-row counts or make a valid bounded
analysis fail when constructing its report. Distinct target candidates
(including UNKNOWN) at the same PC remain distinct. The raw input cap
still applies before normalization, and each individual adjacency is
bounded before copying or sorting. The aggregate raw graph edge cap is
unchanged.

A public report cannot claim more visible plus omitted CALL candidates
than the input cap or publish conflicting summaries for the same target
within one batch. The existing deterministic Java21 self-test covers
both capped and uncapped duplicate observations, distinct targets at a
shared PC, consistent cross-caller receipts and rejected contradictory
receipts, exact and excessive source bounds. This is static source
inventory integrity, not execution, latched MM or physical mapping.
GA-02/03 remain PARTIAL pending the remaining acceptance criteria.


## 2026-12-08 — source-bound CALL inventory for production Ghidra reports

The production GhidraHardwareFlowService now uses a stricter analyzeSourceBound lane. Every reported CALL instruction must have a caller FunctionNode in the same immutable source graph. A resolved direct target must occur in that caller's canonical decoded direct-callee inventory; an unresolved CALL is accepted only when the caller itself retains unknown-control evidence. User-selected/interesting callers must also exist in that graph. Function bodies may be discontiguous and include addresses below the entry point. The Ghidra adapter enumerates instructions in the actual function body; numeric ordering cannot establish ownership. CALL PCs retain unsigned 32-bit address validation.

The legacy source-only analyze entry point remains available for isolated partial-graph consumers and tests; it does not gain execution authority. The new checks prevent a public caller/PC/target tuple from borrowing MM effects from an unrelated callee graph. They still do not prove branch feasibility, actual CALL execution, first SIMCR write, active MM latch, physical bus mapping, VBR/ISR activity or Apply authority. Deterministic Java21 regressions cover valid bound graphs, invented direct edges, missing owners, unresolved calls without owner uncertainty, foreign selected callers, invalid addresses and a body range below the entry point. Exact-head Java25/Ghidra 12.1.4 PUBLIC integration is required before merge. GA-02/03 remain PARTIAL.
