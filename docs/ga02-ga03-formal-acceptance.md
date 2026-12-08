# GA-02 / GA-03 formal acceptance — path-conditional and indirect MMIO evidence

This file is an acceptance trigger, not a feature implementation. Changing it
forces the complete GA-02/03 acceptance set below to execute on one exact pull
request HEAD. GA-02 and GA-03 may be marked DONE only after every named
workflow is SUCCESS on the same SHA, review has no unresolved findings, and
the result is merged without weakening the tested fail-closed contracts.

## Acceptance criteria

GA-02 roadmap criterion:

> Branch/alias/call uncertainty preserved, addresses and source paths.

GA-03 roadmap criterion:

> Synthetic alias joins, call barriers, no invented constants.

These are static-analysis criteria. They do not require proof of the first
executed write, latched SIMCR/MM, physical chip-select wiring or branch
feasibility.

## Required invariants

1. **Path alternatives remain alternatives.**
   Mutually exclusive or incomplete RESET/configuration branches must remain
   separate candidates. Unknown writes, incomplete paths and alias ambiguity
   cannot collapse into a false deterministic register value.

2. **MMIO source paths preserve exact address/width provenance.**
   Direct, register-derived, indexed and P-code stores retain source address,
   width and path evidence. Out-of-width/high CPU32 values and unsupported
   arithmetic become UNKNOWN rather than silent 24-bit aliases.

3. **CALL boundaries are explicit.**
   Direct CALL context may propagate only through bounded source contracts.
   Caller-local A/D facts, branch convergence, return facts, missing targets
   and unresolved calls remain distinguished; no cross-call "last value wins".

4. **Indirect JSR is separate evidence.**
   Byte-witnessed exact targets may produce bounded MAY evidence but are never
   inserted as synthetic direct CALL/RESET/ISR edges.

5. **Alias joins do not invent constants.**
   Conflicting aliases, partial-width writes, indexed uncertainty and P-code
   width/sign-extension ambiguity must fail closed to MAY/UNKNOWN.

6. **Actual Ghidra 12.1.4 exercises the production paths.**
   Genuine synthetic CPU32 tests cover indexed two-hop STORE, adjacent indirect
   JSR provenance and branch-convergent register returns using the exact built
   extension.

## Required exact-HEAD workflows

All of these must report SUCCESS for the same pull-request HEAD:

- **RESET candidate configuration alternatives**
- **Hardware CFG MMIO write provenance**
- **GA-02/03 CPU32 width-aware P-code MMIO constant semantics**
- **GA-02/03 one-hop direct CALL register-context source integrity**
- **GA-02/03 interprocedural CALL-site SIMCR candidate analysis**
- **GA-02/03/11 bounded computed CALL transitive MAY evidence**
- **GA-02/03/11 byte-verified computed JSR SIMCR MM MAY**
- **GA-02/03 real CPU32 indexed STORE through two-hop CALL**
- **GA-02/03 real CPU32 adjacent indirect JSR source provenance**
- **GA-02/03 real Ghidra branch-convergent register-return proof**
- **Hardware Analysis extension integration build**

If a dependency service returns HTTP 429 before product compilation/tests, that
is infrastructure failure, not product PASS or FAIL. Only that failed job may
be retried on the unchanged exact HEAD. Any functional assertion failure
requires correction and a new exact-head acceptance run.

## Boundaries of DONE

Passing this set validates source-honest path-conditional and indirect MMIO
analysis. It does not prove execution order, the first executed SIMCR write,
latched MM, physical CS wiring, active VBR/ISR, feasible branch paths or actual
ECU411 external devices. It does not grant Review/Apply authority and is not a
manual GUI or Supervisor PASS.
