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

## 2026-12-13 — seal derived RAG provenance/page evidence

`RAGSourceProvenance.Assessment` and `RAGIndexedPdfPageEvidence.Page` are now
public immutable read objects with private constructors. `Assessment` can be
issued only by `RAGSourceProvenance.inspect(...)`. A derived indexed PDF
`Page` can be produced only inside `ghidrassist.core` from raw indexed
`Chunk` rows through the existing consistency join used by `RAGEngine`.
`Chunk` deliberately remains a public untrusted DTO because Lucene/index
metadata is input evidence, not a verified receipt.

This closes an in-process construction bypass in which external code could
directly instantiate an `Assessment` claiming
`OFFICIAL_MC68332UM_SHA256_AT_INDEX`, or a `Page` with arbitrary digest/path/
library metadata and feed it into same-document citation checks without
passing through the intended source inspection/join boundary. Public read
accessors, record-style equality/hash behavior and citation rendering are
preserved.

Regression tests now require no public constructors for both derived result
types and require the raw-chunk `join(...)` factory to remain non-public.
All citation-view fixtures build pages through that same package-local join,
including malformed/legacy digest, path and library cases.

This is construction integrity only. A page assembled from consistent index
metadata is still **index-time evidence**, not current-file authentication,
publisher signature, MCU identification or proof that indexed text matches a
physical manual page. Current-file opening still requires the separate SHA-256
recheck in `RAGSourceProvenance.requireCurrentPdf`, and the reviewed
publisher/folio/excerpt witnesses remain authoritative for GA-10/16 claims.

## 2026-12-14 — seal derived geometry and evidence-partition reports

Six MC68332 geometry/partition views now expose public immutable read reports
with private constructors: SIM evidence partition, whole-device evidence
partition, SIM auxiliary geometry, TPURAM geometry, TPU geometry and QSM
geometry. Production can issue these reports only through each class's
`inspect(...)` path, which already validates the selected profile, canonical
register set, offsets, widths, access classes and physical PDF-page claims.

Raw `Row` values remain public DTOs for bounded inspection/testing, but a
caller can no longer wrap arbitrary rows or merely the expected row count in
a ready-made `MC68332` report. This closes a construction bypass in the four
geometry reports where the public constructor previously enforced completeness
by row count without independently recomputing every row's canonical content,
and similarly prevents hand-built partition row/count receipts.

A dedicated Java21 workflow compiles all six views together with their
dependencies and runs six self-tests. Reflection guards require no public
`Report` constructors; the prior foreign/incomplete-report negative tests are
retained by deliberately invoking private constructors inside self-tests.
Repeated `inspect(...)` calls must also retain value equality/hash behavior.

This is in-process construction integrity only. Geometry and partition reports
remain static profile/source evidence: they do not authenticate local PDF
bytes or edition, prove execution, active SIMCR/MM/VBR/ISR, runtime register
values, chip-select wiring, TPU/QSM activity, TPURAM contents or physical
hardware state.
