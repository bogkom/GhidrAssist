# GA-06 — MC683xx profile source coverage and overlap audit

On this independent branch, the selected MC68332 profile remains
an explicit hypothesis, *not* a processor auto-detection. The read-only
Analyze report includes an audit of profile **citation metadata**,
counting register definitions, sources labeled with physical PDF pages,
ambiguous/unverified page labels, bitfield citations, and register range
collisions / module aperture inconsistencies.

This audit does **not** read physical PDFs and never calls a physical
page label proof that a source is correct. It does not add a different
Motorola MCU profile without official source validation. The generic
CPU32 profile has no MC68332 peripheral register table.

The catalog remains extendible in later work through an explicit
documented source/edition/version manifest and checked imports. Ghidra
Review / Apply, register names and memory definitions are unchanged.

Build gate: pure Java synthetic overlap/uncertainty tests and full
Ghidra 12.1.4 extension compile. Real-Ghidra acceptance on a
disposable project must confirm that the new source metadata audit
is non-mutating, does not crowd out the initialization evidence and
is not shown as evidence of an actual connected MCU. No local tests
are claimed by GitHub Actions.

## 2026-11-10 — fail-closed structural source audit

The independent GA-06 profile audit now rejects unbounded (>4096) raw
register specifications before its pairwise overlap scan. Empty or
malformed register/module identities and misaligned 16-/32-bit addresses
are explicit issues even when the record does not overlap another address.
The public coverage summary requires claimed paginated + missing-page
register counts to equal the total catalog, and missing field citations
cannot exceed total fields. Any structural issue, including INVALID and
MISALIGNED_REGISTER, makes collision-free metadata FALSE; source-page
coverage remains a separate, unverified PDF metadata claim, not a
hardware-map proof. Read-only synthetic Java21 regressions and the
full Java25/Ghidra 12.1.4 PUBLIC build guard the change. The existing
selected MC68332 profile remains explicitly chosen, not auto-detected;
no user project or Review/Apply action is altered.

## 2026-12-01 — GA-06/10/16 exact publisher row-report consistency

A public reconstructed `HardwareSimChipSelectTableWitness.Report` must not
claim a complete MC68332 Table D-2 witness from missing/reordered reference
rows, inflated matched counters, contradictory row statuses or invented
profile offsets. For an explicitly selected MC68332, all 26 canonical
publisher register rows must be present in their fixed, reviewed order;
per-row statuses and global matched/missing/conflict counters must agree.
A registered geometry mismatch remains visible as uncertainty; a PDF-only
mismatch may not conceal a changed register word width or offset. Generic
CPU32 has no MC68332 source rows even if it is passed a claimed manual.

These structural checks **do not authenticate PDF bytes or a human editor**.
The parser still must receive page-specific source text; its official PDF
content/digest gate remains a separate GitHub Actions test, and no inferred
active CS, SIMCR/MM latch or physical bus device is asserted. Java21
regressions cover forged public reports, invalid row geometry, positive
incomplete source, and generic CPU32 refusal. A full Ghidra 12.1.4 PUBLIC
Java25 extension build and applicable isolated CI are required before merge.
GA-06/10/16 remain PARTIAL.
