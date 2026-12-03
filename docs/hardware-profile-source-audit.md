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

## 2026-12-03 — expand MC68332 SIM Table D-2 geometry/access coverage

Motorola MC68332UM (1995), Table D-2, printed D-4/D-5, physical PDF
218/219, publisher SHA-256 pin already checked independently in Actions:
expand the bounded source witness from 10 to **49 explicitly access-labelled
implemented SIM register rows**. Sixteen previously unannotated entries
now have D-4 source-page and S or S/U access metadata; SYNCR gains its
D-4 access citation alongside the existing D-6/D-7 field sources.
Existing register offsets, widths, bitfield claims, write policies and
reset values remain unchanged. CSBAR4 has a blank access cell in Table D-2;
its address/name is covered separately by the 26-row CS witness, and this
new access audit does not claim that the blank establishes S.
The pre-existing CSBAR4 profile access hypothesis is unchanged.

The independent row witness tests the printed access token, aligned word
row address, unused upper-byte marker for 8-bit registers and bounded
register-name token. A physical page range must contain the reviewed table
folio. Synthetic negative controls reject a substituted access token or
removed upper-byte marker, wrong folio, substring names and neighbouring
row borrowing. The publisher-byte CI rechecks the same source. This does
not infer actual bus access, active MM, runtime execution, write permission
or Review/Apply approval. GA-06/10/16 remain PARTIAL.

## 2026-12-03 — TPURAM and QSM register and queue geometry

MC68332UM (Motorola 1995), Table D-3, printed D-16 / physical PDF 230,
and Table D-4, D-18 / physical PDF 232, were visually reviewed against
the publisher-hosted manual. The 3 TPURAM control registers and all
16 QSM control/status register definitions now carry exact table
source-page and access-class claims. The 48 existing queue entries
also carry the D-18 citation and configurable S/U access class:
16 receive words ($YFFD00–$YFFD1F), 16 transmit words
($YFFD20–$YFFD3F), 16 command bytes ($YFFD40–$YFFD4F).
These are 67 profile entries, not 67 separately printed table rows.

The independent bounded table witness checks exact address, S/S/U,
register tokens and high/low byte order, including QILR/QIVR,
PQSPAR/DDRQS, SPCR3/SPSR, and unused upper byte at PORTQS.
Queue endpoints and family names must agree before the corresponding
16 entries can match. The existing official SHA-pinned PDF CI extracts
both physical pages and runs the same deterministic positive and
negative tests. Missing/swapped pages, incorrect privilege, byte order,
queue range/name and duplicate address are refused or incomplete.
The existing offsets, widths, no-field/unknown-reset and unknown-write
policy are unchanged. No queue contents, effective access privilege,
TPURAM RAMDS/STOP, active mapping, IRQ or SPI execution is inferred.
GA-06/10/16 remain PARTIAL.

## 2026-12-03 — TPU control and conventional parameter RAM coverage

MC68332UM (Motorola 1995), Table D-5 / D-30 (physical PDF 244)
and Table D-6 / D-37 (physical PDF 251) independently supply source
geometry for the existing 20 control registers and 100 conventional
channel parameter entries. The four HSQR/HSRR registers have configurable
S/U table access, the other sixteen controls S. Parameter words retain
UNKNOWN access because D-6 has no per-word privilege column.
Section 7.2.6, printed 7-3 / physical PDF 157, separately describes
256 bytes (128 words) of physical parameter RAM; the table's 28
unassigned conventional slots are not proof of absent RAM.
No new channel functions, parameter roles, reset or write policy inferred.
Existing 237 profile entries now all have numeric physical page
claims; this does not authenticate arbitrary local documents or make
every hardware property known. The independent bounded D-5/D-6 witness
checks exact access and register name, all sixteen channel rows and
all eight table columns, including unassigned cells. CI checks the same
source on the SHA-pinned publisher PDF. Negative controls cover swapped
folios, wrong access, reordered or invalid word offsets, duplicate rows,
and generic CPU32 exclusion. GA-06/10/16 remain PARTIAL.
