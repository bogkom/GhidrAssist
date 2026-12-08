# GA-05 formal acceptance — safe generic CPU32 vs explicit model Review/Apply

This file is an acceptance trigger, not a feature implementation. Changing it
forces the complete GA-05 acceptance set below to execute on one exact pull
request HEAD. GA-05 may be marked DONE only after every named workflow is
SUCCESS on that same SHA, the pull request has no unresolved review findings,
and the result is merged without weakening the tested contracts.

## Acceptance scope

GA-05 covers safe separation of generic CPU32 from explicitly selected
model-specific hardware proposals and safe Review/Apply behavior. It does not
complete GA-08 naming/history, prove runtime hardware state, authenticate a
human/model actor, establish physical chip-select wiring, or imply manual GUI
or Supervisor acceptance.

The accepted invariants are:

1. **No model inheritance in generic CPU32.**
   The standalone profile test requires generic CPU32 to be non-concrete with
   empty register and module inventories, requires explicit MC68332 selection,
   and rejects unknown device identities.
2. **Unsafe CS proposals fail closed before Apply.**
   The CSBAR Review gates reject MM0/wrong-window sources, conflicting
   alternatives, unknown/partial-width writes, unresolved aliases, incomplete
   CFG evidence and lexical last-write-wins behavior. Generic CPU32 cannot
   produce MC68332 CSBAR proposals.
3. **Pointer-variable changes require explicit review and exact identity.**
   Scoped-variable policy checks exact pointer type/storage, typed receipts,
   revision races, stale identity and refusal to auto-rename.
4. **Review/Apply/Undo/Redo works in genuine isolated Ghidra 12.1.4.**
   The real-Ghidra pointer workflow requires explicit Apply, native Undo/Redo,
   stale-revision refusal and exact Function DB parameter/local identity.
5. **Apply is atomic and collision-safe.**
   The complete extension workflow runs the Java21 atomic Apply source
   contract and Java25 Ghidra 12.1.4 production-JAR synthetic Apply tests,
   including user-owned MEMORY refusal, overlapping MEMORY/REGISTER/VBR
   refusal, VBR type collision, late rollback, positive idempotent Apply and
   no mutation after refused operations.
6. **Persistence never grants ownership.**
   Independent reopen processes verify persisted approved state while refusing
   user-owned blocks and unsafe permissions; later refusals must not mutate
   peer blocks or collateral MEMORY, and explicit positive CS persistence is
   checked independently.

## Required exact-HEAD workflows

All of these must report SUCCESS for the same pull-request HEAD:

- **Hardware profile sanity tests**
- **Hardware CSBAR Review/Apply source gate**
- **Hardware unified CSBAR Review safety**
- **GA-05/08 review-only pointer variable identity and approval policy**
- **GA-05/08 real Ghidra pointer variables Review Apply Undo Redo**
- **Hardware Analysis extension integration build**

The last two use disposable synthetic projects and the pinned Ghidra 12.1.4
PUBLIC distribution. They do not touch ECU411 firmware, a production Ghidra
project, user profiles, Wyse/Precision hosts, or Supervisor workers.

## Result policy

A Maven/dependency HTTP 429 before product compilation is infrastructure
failure, not product PASS or FAIL. Only the failed job may be retried on the
unchanged HEAD. Functional assertion failures require code/test correction and
a new exact-HEAD acceptance run.

Passing this acceptance set is sufficient for the GA-05 roadmap criterion
"No model-inherited unsafe maps; collision/transaction/Undo tests". It is not
evidence that GA-08, GA-13, GA-17 or GA-18 are complete.
