# GA-11 formal acceptance — static vector/VBR/ISR candidates remain non-active

This file is an acceptance trigger, not a feature implementation. Changing it
forces the complete GA-11 acceptance set below to execute on one exact pull
request HEAD. GA-11 may be marked DONE only after every named workflow is
SUCCESS on the same SHA, review has no unresolved findings, and the result is
merged without weakening the tested fail-closed contracts.

## Acceptance criterion

Roadmap criterion:

> Static candidates not treated as active IRQs.

For this criterion, "static candidate" includes image-zero vector pointers,
RESET-relative handler candidates, source-scoped MOVEC/VBR relocated tables,
vector-handler MM/alias source evidence and retained indirect-JSR/MOVEC source
correlation. None of these may imply interrupt execution, active VBR, an ISR
dispatch edge, latched MM state, physical MCU wiring or branch feasibility.

## Required invariants

1. **Vector pointers are candidates, not active interrupts.**
   The independent vector model must distinguish exact function-entry,
   interior-function, unmapped, invalid and unknown pointers and explicitly
   reject dynamic ISR/VBR claims.

2. **RESET membership is static source evidence.**
   Vector-to-RESET correlation must preserve recognized/candidate/unknown and
   incomplete frontiers. A vector-table pointer is not a direct CALL edge and
   CFG reachability is not execution.

3. **Relocated VBR is source-scoped.**
   MOVEC-to-VBR evidence identifies a bounded table candidate only under the
   explicit device/source conditions. It does not establish that the write
   executed or that the table became active.

4. **Vector-handler MM evidence stays MAY/UNKNOWN.**
   MM, alias and unresolved-flow paths must remain bounded static evidence and
   cannot turn a handler candidate into an active IRQ/ISR claim.

5. **Indirect JSR/MOVEC co-location does not create interrupt reachability.**
   Joint source evidence may associate exact source identities while retaining
   the rule that byte-witnessed indirect JSR targets are not synthetic direct
   CALL/RESET/ISR edges.

6. **Generic CPU32 and selected MC68332 remain distinct.**
   Model-specific 24-bit vector constraints and relocated-VBR interpretations
   require explicit MC68332 selection; generic CPU32 does not inherit them.

7. **Actual Ghidra 12.1.4 integration is reversible and isolated.**
   Genuine synthetic headless tests must validate both image-zero and
   MOVEC-relocated vector-table behavior using the exact built extension.
   The full extension must compile against Ghidra 12.1.4 PUBLIC.

## Required exact-HEAD workflows

All of these must report SUCCESS for the same pull-request HEAD:

- **Hardware exception vector candidates tests**
- **GA-01/02/03/11 static vector/RESET correlation regressions**
- **GA-11 bounded relocated VBR source-table evidence**
- **GA-11 real Ghidra 12.1.4 headless synthetic vectors**
- **GA-11 real Ghidra MOVEC relocated VBR vector-table candidates**
- **GA-02/03/11 exact vector-handler SIMCR MM source roots**
- **GA-01/02/03/11 RESET indirect SIMCR MM and MOVEC source correlation**
- **GA-06/11 MC68332 profile-bound VBR pointer evidence**
- **Hardware Analysis extension integration build**

If a dependency service returns HTTP 429 before product compilation/tests, that
is infrastructure failure, not product PASS or FAIL. Only that failed job may
be retried on the unchanged exact HEAD. Any functional assertion failure
requires correction and a new exact-head acceptance run.

## Boundaries of DONE

Passing this set is sufficient only for GA-11's roadmap criterion that static
interrupt/exception candidates are not promoted to active IRQ/ISR claims. It
does **not** prove which vectors execute on ECU411, actual VBR contents at
runtime, interrupt enable/mask state, peripheral IRQ assertion, branch
feasibility, first/latched SIMCR MM state, physical bus mapping or external
wiring. It does not complete GA-01/02/03, does not grant Review/Apply
authority, and is not a manual GUI or Supervisor PASS.
