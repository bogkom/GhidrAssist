# GA-01 formal acceptance — RESET vector/entry and bounded initialization flow

This file is an acceptance trigger, not a feature implementation. Changing it
forces the complete GA-01 acceptance set below to execute on one exact pull
request HEAD. GA-01 may be marked DONE only after every named workflow is
SUCCESS on the same SHA, review has no unresolved findings, and the result is
merged without weakening the tested fail-closed contracts.

## Acceptance criterion

Roadmap criterion:

> Validate vector bytes / entry, distinguish reachable/candidate/unknown.

This criterion is intentionally static. "Reachable" means bounded direct-CALL
graph reachability from the recognized RESET entry under the decoded source
graph. It does not mean executed firmware control flow or branch feasibility.

## Required invariants

1. **Vector bytes and decoder input are reproducible.**
   The synthetic CPU32 fixture bytes are deterministic and SHA-bound. Runtime
   decoded STORE/MOVEC evidence must come from the exact installed extension,
   not a stale or external JAR.

2. **RESET requires an exact function entry.**
   A vector pointer to the interior of a function is a candidate/invalid-root
   condition, never silently promoted to the RESET function entry.

3. **Reachable, candidate and unknown remain distinct.**
   Recognized bounded direct-CALL descendants are reachable only in the static
   source graph. Missing targets, indirect calls, depth/node limits, cycles or
   incomplete roots remain explicit UNKNOWN/incomplete evidence rather than
   negative proof or invented reachability.

4. **Vector pointers do not create CALL edges.**
   Image-zero vector candidates and RESET-relative vector relations remain
   separate from the direct-CALL graph.

5. **Actual Ghidra 12.1.4 integration uses isolated synthetic data.**
   Genuine headless tests must execute the production decoder and RESET path
   logic against SHA-pinned Ghidra 12.1.4 PUBLIC and the exact built extension.

## Required exact-HEAD workflows

All of these must report SUCCESS for the same pull-request HEAD:

- **Hardware RESET static flow tests**
- **GA-01/11 real Ghidra RESET interior entry refusal**
- **GA-01/02/03/11 static vector/RESET correlation regressions**
- **Hardware exception vector candidates tests**
- **Hardware Analysis extension integration build**

If a dependency service returns HTTP 429 before product compilation/tests, that
is infrastructure failure, not product PASS or FAIL. Only that failed job may
be retried on the unchanged exact HEAD. Any functional assertion failure
requires correction and a new exact-head acceptance run.

## Boundaries of DONE

Passing this set validates RESET vector bytes/entry handling and the distinction
between bounded static reachable, candidate and unknown states. It does not
prove the real ECU411 execution path, branch feasibility, first executed
SIMCR/MM write, physical chip-select wiring, active VBR/ISR, interrupt state,
or external peripheral behavior. It does not complete GA-02/03, does not grant
Review/Apply authority, and is not a manual GUI or Supervisor PASS.
