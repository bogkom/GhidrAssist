# GA-04 formal acceptance — deterministic twelve-select CS table

This file is an acceptance trigger, not a feature implementation. Changing it
forces the complete GA-04 acceptance set to execute on one exact pull-request
HEAD. GA-04 may be marked DONE only after every named workflow is SUCCESS on
that SHA, review has no unresolved findings, and the result is merged without
weakening the tested contracts.

## Roadmap criterion

> 12 separate rows, start/end/size, missing values UNKNOWN, model scope.

The formal acceptance tests these invariants together.

1. **Exactly twelve independent rows.**
   Selected MC68332 output contains CSBOOT and CS0..CS10 exactly once. Empty or
   partial evidence never drops a row.
2. **Decoded geometry is explicit and bounded.**
   A known CSBAR produces deterministic 24-bit start/end/size values through
   the existing MC68332 decoder. Missing CSBAR produces UNKNOWN start/end/size;
   CSOR/CSPAR without CSBAR never synthesize an address window.
3. **Partial evidence remains visibly partial.**
   Missing CSOR/CSPAR is reported as PARTIAL/UNKNOWN and conflicts or unknown
   writes cannot become a false map.
4. **No cross-context state synthesis.**
   Conditional decoded rows may come only from one bounded function-local CFG
   snapshot. MM0/MM1, different instruction PCs, different branches or
   duplicate snapshot identities are not merged into one fabricated state.
5. **Explicit model scope.**
   Generic CPU32 never inherits MC68332 chip-select semantics or the 12-row
   model-specific table.
6. **Analyze/overview integration stays source-honest.**
   The three-part overview exposes twelve source-coverage rows only under an
   explicitly selected MC68332 profile and labels them NOT a decoded map;
   canonical export/RAG text contains the same overview and full evidence.
7. **Current extension still builds and executes synthetic safety gates.**
   The complete Java25 build uses the SHA-pinned official Ghidra 12.1.4 PUBLIC
   distribution and retains existing isolated genuine-Ghidra regressions.

## Required exact-HEAD workflows

- **Hardware Analyze three-part overview tests**
- **Hardware profile sanity tests**
- **Hardware Analysis extension integration build**

## Boundaries of acceptance

DONE means the deterministic conditional table/report criterion above is
satisfied. It does not claim that any CS range is active in ECU411, that a
particular function/branch executed, that MM0/MM1 is latched, that an external
chip exists at a decoded window, or that physical bus wiring matches the
candidate. No Apply authority, manual GUI PASS or Supervisor PASS is inferred.
