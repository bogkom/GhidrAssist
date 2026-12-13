# GA-18 formal acceptance — Automation API v3 and exact-head CI

This file is the current GA-18 acceptance trigger. It replaces the obsolete
requirement to reactivate the historical Wyse/Precision Supervisor queue with
the project owner's current operating rule: develop and accept GA-18 through
Automation API v3 and isolated GitHub Actions. Historical private Supervisor
reports remain archival evidence only and are not rerun or treated as a current
standing host authorization.

## Current acceptance criterion

GA-18 is accepted only when one exact pull-request HEAD demonstrates all of the
following without using the original ECU411 firmware, production Ghidra
project, user profile, OAuth secrets, local Wyse/Precision workers, Supervisor
timers or native Codex Goal sessions.

1. **Canonical local Automation API v3 transport.**
   Session receipts use schema v3, bounded canonical JSON, a valid local port
   and unpredictable Bearer token. Duplicate/escaped keys, malformed types,
   oversized receipts/responses, non-finite JSON and non-loopback assumptions
   fail closed.

2. **Exact Program/source identity.**
   Live operations are tied to the active Ghidra Program object, modification
   revision and imported executable SHA-256 where required. Stale run, source
   generation, cursor, Program switch or mismatched working-copy identity is
   rejected instead of silently rebinding.

3. **Explicit capability, never authentication-implies-write.**
   Bearer authentication alone grants no write authority. Production writes
   remain disabled. The only automated write acceptance is the pre-existing
   isolated review-copy AUTO_SAFE path, enabled explicitly for a writable copy
   and rechecked against exact project path, Program path and executable SHA
   before Review prepare/apply/undo.

4. **Review/Apply/Undo is bounded and fail-closed.**
   A real isolated Ghidra 12.1.4 CodeBrowser must prove one reviewed proposal,
   single-use approval token, Apply receipt, native Undo, wrong-token refusal,
   second-Undo refusal and source-SHA mismatch refusal before any copy write.

5. **Agentic/tool quotas and policy remain explicit.**
   Findings/tool text and pages are bounded; truncation/loss remains visible.
   ReAct gets a fresh run-local policy and call budget, does not inherit an old
   run's tool or Apply authority, and terminal budget/cancel states cannot be
   promoted by delayed callbacks.

6. **Real transport handoff is exercised end-to-end.**
   An existing native read-only Ghidra tool is invoked by ReAct in genuine
   isolated CodeBrowser, exposed through authenticated Automation JSON-RPC and
   consumed by the separate CLI. Offline checkpoints/history remain read-only
   evidence and never restore model state or permissions.

7. **Exact-head build and synthetic isolation.**
   The complete extension builds against SHA-256-pinned Ghidra 12.1.4 PUBLIC on
   Java 25. Acceptance evidence comes from deterministic/synthetic isolated CI,
   not from a production firmware execution claim.

## Required exact-HEAD workflows

All of these must report SUCCESS on the same pull-request HEAD:

- **GA-18 agent launcher contract**
- **GA-18 isolated review-copy Automation API regression**
- **GA-15 bounded agent findings and context regressions**
- **GA-12/15 real ReAct evidence pages and explicit local checkpoint**
- **GA-15/18 running ReAct cancel, Program switch and late callback E2E**
- **GA-15/18 real ReAct Ghidra tool through JSON-RPC and CLI**
- **Hardware Analysis extension integration build**

A dependency HTTP 429 before product compilation/tests is infrastructure
failure, not PASS/FAIL of product semantics. Only that failed job may be retried
on the unchanged exact HEAD. Any functional assertion failure requires a fix
and a new exact-head acceptance set.

## Boundaries of DONE

GA-18 DONE under this criterion means the current Automation API/CI test path is
authenticated, bounded, source-pinned, quota/policy guarded and capable of
safe isolated Review/Apply/Undo. It does **not** reactivate historical local
Supervisor workers, authorize production writes, prove private ECU411 firmware
execution or MCU runtime state, authenticate a human/AI actor, or constitute a
manual visual GUI/Supervisor PASS.

## 2026-12-13 — readiness receipt temp-cleanup identity fence

The local Automation readiness publisher already used fsync-before-publication
and hard-link create-no-overwrite semantics for the final receipt. Its cleanup
path previously called `deleteIfExists` on the temporary pathname without
rechecking that the pathname still named the publisher's file. A local process
able to replace that random temp pathname after final publication could
therefore cause cleanup to delete a foreign replacement.

Cleanup is now identity-bound. After successful hard-link publication, the
temporary pathname is removed only when it still matches the **captured
original temp identity** and `Files.isSameFile(temp, final)` also proves that
both names still refer to the published receipt inode. This prevents a local
process from replacing both pathnames with one foreign inode merely to satisfy
`isSameFile`. If publication fails before the hard link exists, cleanup falls
back to the captured regular-file identity/metadata and leaves a changed
pathname untouched. Deterministic Java21 race regressions replace only the temp
pathname and independently replace both temp/final names with one foreign
inode; in both cases foreign replacements survive cleanup.

This is a local filesystem cleanup-safety fence only. It does not authenticate
the readiness JSON, grant Automation API access, change the Bearer token
boundary, authorize writes, or make a launcher receipt evidence of firmware
execution or hardware state.
