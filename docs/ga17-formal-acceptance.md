# GA-17 formal acceptance — isolated Ghidra 12.1.4 CI and rollback

This file is an acceptance trigger, not a feature implementation. Changing it
forces the GA-17 acceptance set below to execute on one exact pull-request HEAD.
GA-17 may be marked DONE only after every named workflow is SUCCESS on that
SHA, review has no unresolved findings, and the result is merged without
weakening the tested contracts.

## Roadmap criterion

> Compile 12.1.4, record artifacts/hashes, reversible actual-Ghidra test.

The formal acceptance tests these invariants together.

1. **Exact Ghidra 12.1.4 PUBLIC is used.**
   CI downloads the official release ZIP and verifies the pinned SHA-256 before
   extraction. The full extension is compiled with Java 25 using buildExtension.
2. **The tested installable artifact is recorded with a digest.**
   The complete extension workflow verifies the generated installable ZIP,
   writes SHA256SUMS.txt, verifies that checksum and uploads the ZIP plus digest
   as an Actions artifact.
3. **Actual Ghidra mutation tests are reversible.**
   Disposable synthetic CPU32 Programs exercise production Apply preflight,
   transaction rollback, late rollback, collision refusal, idempotent positive
   Apply and independent reopen persistence without touching a production
   project.
4. **Native Undo/Redo is independently exercised.**
   The real-Ghidra pointer-variable workflow builds the exact extension, records
   its SHA-256 and verifies explicit Review/Apply followed by native Undo/Redo
   and stale-identity refusal in an isolated Ghidra 12.1.4 Program.
5. **Dependency retry cannot hide product failures.**
   The GA-17 retry helper's deterministic negative controls prove bounded retry
   is limited to dependency-resolution HTTP 429 and refuses compiler/mixed or
   arbitrary failures.

## Required exact-HEAD workflows

- **Hardware Analysis extension integration build**
- **GA-05/08 real Ghidra pointer variables Review Apply Undo Redo**
- **GA-17 isolated Gradle dependency retry negative controls**

## Boundaries of acceptance

DONE means the public GitHub Actions path satisfies the criterion above using
synthetic/isolated Ghidra 12.1.4 projects. It does not mean every workflow is
immune to third-party outages, does not run or certify the private ECU411
firmware/project, does not re-enable Wyse/Precision/Supervisor workers, and is
not a manual GUI or formal Supervisor PASS. Runtime MCU execution and physical
hardware state remain outside GA-17.
