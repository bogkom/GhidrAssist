# GA-02/03/11 — bounded SIMCR/MM MAY evidence for byte-proven CPU32 indirect JSR

Status: **CI CANDIDATE**, 2026-11-06. Source baseline after integrated
[PR #187](https://github.com/bogkom/GhidrAssist/pull/187),
`8fcf2abeddf11b9982061bed8f957d466df45033`.

## Problem

The existing bounded indirect JSR source verifier can establish, from
synthetic byte-verified CPU32 `MOVEA.L #imm,An` and `JSR (An)`,
a **possible exact target** without making a direct CALL edge.
PR #187 added transitive MAY memory STORE/VBR effects, but any STORE
might be unrelated to MC68332 SIMCR/MM. Its generic memory conclusion
cannot be interpreted as proof of an MM bit source.

## Change

`HardwareIndirectMmMay` joins **only already verified and displayed**
`HardwareIndirectCallEvidence.Site` witnesses with the existing
`HardwareInterproceduralMmEffects.FunctionNode` graph of possible
SIMCR/MM **low-byte overlap** sources. It reuses the existing
bounded/interprocedural solver: 4 direct-call levels, 100 scheduled nodes
per computed target and an aggregate budget of 16384 distinct scheduled
targets. Display is capped at 16 byte-witnessed computed-JSR rows.

The independent Markdown classification is:

- `STATIC_MAY_MM_LOW_BYTE`: at least one source STORE that may overlap
  MC68332 SIMCR/MM low byte in the target's inspected subtree.
- `UNKNOWN`: no such observed source but unknown alias/STORE width,
  unknown CALLOTHER/computed CALL, missing child, recursion, or hit budget.
- `NOT_OBSERVED_IN_BOUNDED_SOURCE`: no observed candidate and no
  uncertainty within the bounded, inspected source graph. **Not**
  a proof of hardware MM absence or an executed firmware path.

Both `MM0` and `MM1` are possible alternatives until hardware state
is known; neither is asserted latched. The independent source report
lists caller PC, JSR PC, witness target, unknown width/alias, unknown
CALL/flow, cycle/limit, examined functions and source provenance.

## Fail-closed boundaries

- Requires **explicit MC68332** selection. Generic CPU32 reports
  no device-specific SIMCR/MM classification.
- Does NOT add or update direct CALL graph edges, RESET visitation,
  VBR relocation, ISR activation or Ghidra analysis revision.
- Does NOT grant Review/Apply/Undo or infer that source STORE executed.
- If more than 16 witnesses are supplied, the deterministic display
  reports omitted rows as UNKNOWN. Input duplicate/invalid IDs reject;
  source graph caps/unknowns are inherited intact.

## Regression

Java21 pure-source `HardwareIndirectMmMaySelfTest` checks a local and
transitive possible SIMCR/MM STORE, negative bounded subtree,
unknown address/width, missing targets, unknown control flow,
cycles, depth cut, a 17th omitted site, deterministic row ordering,
immutable results, invalid caps, and **no false RESET reachability**.
Real isolated synthetic Ghidra 12.1.4 PUBLIC
`indirect-adjacent` and `indirect-bounded` fixtures compare
actual CPU32 decoded MOVEA/JSR bytes with a real SIMCR leaf at
`0x700`; unknown computed XREFs are not promoted. Existing
real Ghidra / Java25 full extension build is required at exact PR SHA.

No original ECU411 firmware, local user Program, Wyse/Precision,
legacy Supervisor, stopped timers, AI model or unauthorized write used.


## 2026-12-08 — production indirect SIMCR/MM graph membership

The production SIMCR/MM MAY report now uses HardwareIndirectMmMay.analyzeSourceBound. Caller and byte-verified exact target must both occur in the same HardwareInterproceduralMmEffects function inventory before any target-rooted MM/alias/UNKNOWN subtree is reported. All supplied witnesses are checked even when the display cap later omits them.

No direct edge is required or created: a positive regression explicitly uses a caller whose canonical calls() list is empty. The indirect witness remains separate from direct CALL, RESET visitation, vector/ISR membership and branch feasibility. Missing caller/target identities are rejected only by the strict production lane; legacy analyze continues to expose generic bounded missing-target UNKNOWN behavior for source-only tests and callers.


## 2026-12-08 — retained joint-source inventory is source-bound

The in-memory RESET / indirect-JSR / MOVEC inventory used by Automation
pagination now distinguishes legacy structural snapshots from a production
source-bound snapshot. Production creation uses
HardwareResetIndirectVbrSourceBinding.bind and requires:

- exact replay of resetVisited from resetRoot over the same bounded direct-CALL
  graph used by Analyze;
- identical function-entry universes and identical canonical direct-CALL
  adjacency for the direct-CALL and SIMCR/MM graphs;
- every byte-witnessed indirect caller and exact target in that universe;
- every retained MOVEC owner in that universe.

The factory deliberately does not require an indirect target to appear in the
caller's directCallees/calls list. The indirect JSR remains separate evidence,
not a new direct CALL/RESET/ISR edge.

A package-internal-constructor SourceBinding receipt, created only by the dedicated production binding class, is tied to the exact immutable
inventory, RESET flags, omission counts and source-function entry set.
Legacy seven-argument SourceInventory construction remains available for
source-only tests, but sourceBoundPage and the Hardware Analysis Automation
API refuse it. Production GhidraHardwareFlowService refuses to publish a
non-null unbound inventory in Report, and the API rechecks sourceBound before
every page as well as the existing Program revision, generation and stage
epoch fences.

This receipt is process-local source consistency, not authentication or
execution proof. It is not serialized by the durable CFG checkpoint and does
not establish actual JSR execution, active MM/VBR/ISR, physical MCU mapping,
branch feasibility or Apply authority.

## 2026-12-13 — seal retained source-binding construction

The retained RESET / indirect-JSR / MOVEC source inventory remains a public,
immutable read surface, but the source-bound form can no longer be
reconstructed through a public record constructor or by extracting its opaque
`SourceBinding`. Public callers keep the seven-argument legacy/source-only
constructor; such inventories are structurally validated and always
`sourceBound=false`. The package-only bound constructor is used only after
`HardwareResetIndirectVbrSourceBinding.bind` has replayed RESET and reconciled
the CALL/MM function universes and direct adjacency.

This closes a construction-integrity gap in which a caller could obtain the
opaque binding from one valid inventory and invoke the record's public
canonical constructor to mint another `sourceBound=true` object without
running the binder again. Visible inventory rows could not be changed because
the receipt already matched them, but the public API still violated the
stated rule that a bound receipt is issued only by graph/root validation.

The sealed class preserves the existing public read accessors, source-only
construction, pagination and record-style value equality for legacy
inventories. Reflection regression requires exactly one public seven-argument
constructor, no public `binding()` method and no public `SourceBinding`
constructor. This is process-local receipt construction integrity only: it is
not Program authentication, durable provenance, executed-JSR evidence,
active SIMCR/MM or VBR/ISR state, physical mapping or Review/Apply authority.
