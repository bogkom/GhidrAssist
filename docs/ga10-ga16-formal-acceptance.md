# GA-10 / GA-16 formal acceptance — sourced bitfields and PDF/RAG provenance

This file is an acceptance trigger, not a feature implementation. Changing it
forces the complete GA-10/16 acceptance set below to execute on one exact pull
request HEAD. GA-10 and GA-16 may be marked DONE only after every named
workflow is SUCCESS on that same SHA, review has no unresolved findings, and
the result is merged without weakening the tested contracts.

## Roadmap criteria

GA-10 acceptance criterion:

> Unknown fields UNKNOWN; model- and edition-specific source.

GA-16 acceptance criterion:

> No auto-promotion of ambiguous PDF rows; page/edition evidence.

The formal acceptance therefore tests the following invariants together.

1. **Unknown or unsupported bitfields fail closed.**
   The standalone bitfield decoder requires an explicitly selected concrete
   device, exact register width, a complete observed literal and reviewed
   source fields. Generic CPU32, unknown values, width mismatches, unsupported
   registers and unreviewed fields remain UNKNOWN/refused rather than
   inheriting MC68332 meaning.
2. **Profile and source scope are device-specific.**
   Generic CPU32 has no MC68332 register/module inheritance. The explicit
   MC68332 catalog retains per-register source metadata, physical PDF claims
   and source-gap auditing.
3. **Edition and physical PDF pages are independently authenticated.**
   The publisher workflow verifies the fixed 265-page NXP-hosted MC68332UM
   SHA-256 before extracting reviewed physical pages. SIMCR/SYNCR, RSR,
   SYPCR/PICR/PITR and Port E/F source packages must re-derive their reviewed
   page/folio/excerpt witnesses from that authenticated document.
4. **Indexed RAG evidence never becomes current-file authentication.**
   Reviewed citation views require explicit device=MC68332, one consistent
   indexed document snapshot and the official index-time publisher SHA. Views
   retain physical PDF page / printed-folio evidence and explicit caveats that
   indexed-text hash equality is not current-file authentication, hardware
   execution or Apply authority.
5. **Printed folios are not inferred from arbitrary labels.**
   The physical/printed folio sequence regression rejects unsupported,
   reordered or ambiguous page claims and keeps unknown page labels UNKNOWN.
   Table/figure/manual labels cannot silently become printed page evidence.
6. **Current product still builds against Ghidra 12.1.4 PUBLIC.**
   The complete Java25 extension build uses the SHA-256-pinned official Ghidra
   12.1.4 distribution and retains the existing isolated synthetic Ghidra
   safety regressions.

## Required exact-HEAD workflows

All of these must report SUCCESS for the same pull-request HEAD:

- **Hardware sourced bitfield decoder tests**
- **Hardware profile sanity tests**
- **Hardware profile source coverage audit**
- **GA-10/16 official MC68332UM PDF source and folio verification**
- **GA-06/10/16 RAG PDF index digest and source integrity**
- **Hardware PDF physical/printed folio sequence regression**
- **Hardware Analysis extension integration build**

The publisher workflow may access the public NXP manual only inside GitHub
Actions and validates its pinned SHA-256 before source extraction. No PDF bytes
are committed or returned as artifacts.

## Boundaries of acceptance

Passing this set means the roadmap criteria above are accepted for the current
supported sourced-field and PDF/RAG mechanisms. It does **not** mean every
MC68332 register now has decoded fields; unreviewed fields are expected to
remain UNKNOWN. It also does not prove runtime pin levels, active MM/CS/VBR/ISR,
firmware execution, physical ECU wiring, current on-disk manual bytes, manual
GUI acceptance, Supervisor PASS or Apply authority.

A network/dependency failure before product/source tests is infrastructure
failure, not PASS or product FAIL. Only the failed job may be retried on an
unchanged HEAD. Functional source, provenance, decode or build failures require
a corrected new exact HEAD.
