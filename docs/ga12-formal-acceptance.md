# GA-12 formal acceptance — version-aware resumable analysis

This file is an acceptance trigger, not a feature implementation. Changing it
forces the complete GA-12 acceptance set to execute on one exact pull-request
HEAD. GA-12 may be marked DONE only after every named workflow is SUCCESS on
that SHA, review has no unresolved findings, and the result is merged without
weakening the tested contracts.

## Roadmap criterion

> Program identity, input hash, invalidation and resume regressions.

The formal acceptance tests these invariants together.

1. **Exact Program/source identity.**
   In-memory and durable cache ownership is bound to the exact Program object
   or durable project/source identity rather than an equal-looking Program.
   Weak identity bookkeeping, explicit clear tombstones and source fences are
   regression-tested.
2. **Input fingerprint/hash is part of the durable key.**
   Durable reuse includes imported executable SHA, source/Listing fingerprint,
   installed analyzer JAR SHA, language and selected MCU profile. A changed or
   missing source fingerprint cannot publish/reuse the prior completed stage.
3. **Invalidation is fail-closed.**
   Program edits, changed post-CALL outputs, changed partial worklists,
   revision/epoch changes and explicit clear invalidate affected cache state.
   A stale or in-flight result cannot republish over a newer generation.
4. **Partial and completed work can resume safely.**
   Function-local fixed-point state and completed CFG stages resume only from
   matching source keys. Reopen/fresh-JVM regressions prove cold compute,
   persisted reuse, edit-triggered recompute and explicit-clear recompute.
5. **Durable publication is bounded and atomic.**
   The completed-stage store uses canonical framing/checksums, safe slot and
   permission checks, bounded payloads and atomic replacement. Corrupt,
   noncanonical or unsafe checkpoints become misses/refusals rather than
   accepted analysis state.
6. **Current product still builds against Ghidra 12.1.4 PUBLIC.**
   The complete Java25 extension build uses the SHA-pinned official Ghidra
   12.1.4 distribution and retains existing isolated genuine-Ghidra safety
   regressions.

## Required exact-HEAD workflows

- **GA-02/03 plus GA-12 verified CALL checkpoint signature integration**
- **Hardware completed-stage checkpoint regressions**
- **GA-12 durable completed-stage checkpoint safety**
- **GA-12 real Ghidra partial-function CFG resume and explicit invalidate**
- **GA-12 real Ghidra durable CFG checkpoint across fresh JVMs**
- **Hardware Analysis extension integration build**

## Boundaries of acceptance

DONE means the roadmap criterion above is satisfied for GhidrAssist's bounded
analysis/checkpoint mechanism. It does not authenticate a same-owner hostile
local writer, guarantee power-loss durability of directory metadata, restore an
LLM/model session, prove firmware execution or physical hardware state, grant
Apply authority, or claim manual GUI/Supervisor PASS. Durable reuse remains
opt-in and source-keyed; a cache miss is always allowed to recompute live
analysis.

## 2026-12-13 — durable checkpoint destination identity fence

The opt-in GA-12 completed-stage disk cache now binds one publication attempt
to the exact final-path state observed before the potentially slow temporary
write. If the slot already exists, refresh is allowed only when the final
regular file still has the same stable file identity, creation/modification
metadata and size immediately before the atomic replacement. If the slot was
absent, a file that appears before publication is never silently overwritten.

This removes the previous broad TOCTOU window in which the second preflight
accepted any private regular file at the same pathname. Deterministic Java21
regressions replace an existing slot with a different inode and independently
create a formerly absent slot between fsync and the final check; both foreign
files survive and temporary checkpoint files are removed.

The fence is fail-closed when an existing destination filesystem cannot expose
a stable `BasicFileAttributes.fileKey`. It remains a local cache safety fence,
not an authenticity mechanism or a cross-process compare-and-swap primitive.
There is still an unavoidable narrow race after the final identity check and
before `ATOMIC_MOVE(REPLACE_EXISTING)` on generic Java NIO filesystems. The
checkpoint checksum remains corruption detection rather than a MAC, and no
restored report gains model/session, Review/Apply, execution or hardware-state
authority.
