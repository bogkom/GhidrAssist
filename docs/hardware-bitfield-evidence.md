# GA-10 — Sourced bitfield evidence (candidate implementation)

Source baseline: PR #53 (commit `bd0a0a60eaa610e19581bd67fd16d29c637bfb8e`).
The decoder is limited to *explicitly selected MC68332* and bitfield
definitions carrying a verified source-page marker in `HardwareProfiles`.

## Behavior

- The current integration annotates **only direct immediate `MOVE.W #...` to
  SIMCR** in Listing/XREF Analyze output, and only for the concrete selected
  device. The original read-only evidence rows remain visible for every site.
- SIMCR `MM` (mask 0x0040), `SUPV` (0x0080), and `IARB` (0x000F)
  are decoded as masked values using the existing MC68332 profile metadata,
  with the PDF physical-page references from those definitions.
- All other SIMCR bits remain `UNINTERPRETED`; other registers without
  sourced field definitions return `NO_SOURCED_FIELDS`.
- Unknown constants, wrong access width, out-of-range values, missing device,
  generic CPU32 and unrecognized registers do **not** produce device assertions.
- No claim is made that a code site was reached. This is **not** a reset/first
  successful write or a confirmed write-once MM latch state. The CFG/P-code
  path conditions and actual runtime hardware configuration remain unknown.
- No symbols, memory regions, types, Ghidra database, OAuth tokens or RAG
  documents are modified. Review / Apply is unchanged.

## Verification

GitHub Actions: standalone Java regression `hardware-bitfield-decoder-tests.yml`
and full Ghidra 12.1.4 extension build `hardware-extension-build.yml`.
The workflow result must be checked for the exact PR head before accepting.

Pending isolated real-Ghidra acceptance: on a project COPY of ECU411, select
MC68332 and verify a directly recognized `MOVE.W #0x40CA` SIMCR site
shows MM=1, SUPV=1 and IARB=0xA with PDF evidence; non-MOVE.W sites
must not gain synthetic bitfield values. In generic CPU32 survey mode
no MC68332 bitfield interpretation may be displayed. Ensure no write to
the project and compare with the existing CSBOOT table and RESET report.
No Supervisor plan is approved or submitted by this code change.

## 2026-11-03 — strict shared PDF page-claim validation

The GA-10 decoder and GA-06 external profile preview now use the same
`ManualPdfPageClaim` **syntax-only** validator. A label such as
`PDF pages 219-220` must contain exactly one bounded ascending
numeric claim, with no malformed range tail, contradictory second claim
or explicit UNKNOWN/UNVERIFIED/AMBIGUOUS qualifier. A descending range
or excessive page number never licenses decoding a bit as source-backed;
it remains `NO_SOURCED_FIELDS` or an unverified profile page instead.
This parser does **not** verify actual PDF bytes or an edition. Tests
are standalone Java and extension CI only, no host or firmware files.


## 2026-11-06 — GA-10/16 SIMCR+SYNCR sourced field/page consolidation

This larger acceptance package explicitly selects **MC68332** and binds both
SIMCR and SYNCR complete-word literals to the printed/physical folios of
the publisher-hosted [MC68332UM](https://www.nxp.com/docs/en/user-guide/MC68332UM.pdf),
**Motorola 1995**. The public PDF has 265 physical pages. Page numbers below
are **one-based physical PDF pages**, not the printed appendix labels.

| Register | Modeled fields | Printed page | Physical PDF page | Unmodeled mask |
|---|---|---|---|---|
| SIMCR | EXOFF 0x8000, FRZSW 0x4000, FRZBM 0x2000, SLVEN 0x0800, SHEN[1:0] 0x0300 | D-5 | 219 | |
| SIMCR | SUPV 0x0080, MM 0x0040, IARB[3:0] 0x000F | D-5/D-6 | 219–220 | **0x1430**, all other bits uninterpreted |
| SYNCR | W 0x8000, X 0x4000, Y[5:0] 0x3F00, EDIV 0x0080 | D-6 | 220 | |
| SYNCR | RSTEN 0x0004, STSIM 0x0002, STEXT 0x0001 | D-7 | 221 | **0x0078**, including SLIMP/SLOCK status bits |

**Scope:** field interpretations apply only to complete, direct,
full-width `MOVE.W #literal` source candidates under the explicitly
selected MC68332 profile. The analyzer now displays SYNCR alongside SIMCR,
and the Overview counts its source sites independently. Neither literal
value nor a control-field name establishes execution, reset values, an
active clock, or the first write to write-once MM. RSR status fields,
unknown/reserved bits, partial writes, indirect stores and unrecognized
registers remain uninterpreted.

`HardwareBitfieldSourceLedger` emits **15 immutable field-to-page claim
records** into Full Evidence, canonical exported Markdown and read-only
RAG context, showing register, field, exact mask, edition claim, source
URL and physical PDF page. Focused SIMCR/SYNCR RAG retrieval includes only
the relevant register's citations and explicitly counts omitted rows when
its context budget is exceeded. Generic CPU32 mode has no device field
interpretation and no MC68332 source ledger.

**Source authentication boundary:** visual inspection of the
publisher-hosted D-5/D-6/D-7 pages identifies these fields and folios.
The portable runtime ledger is still **CLAIM_ONLY**: it does not read a
local PDF, authenticate its bytes, independently identify the edition,
or attest physical hardware. The dedicated official-PDF Actions gate
downloads from the NXP URL and checks the reviewed **exact SHA-256 pin**:
`02c2cb99738dd45a785798bba3e7dcc34bb0d54fb5fba42900e6ecb8356bf28a`.
On the tested public GitHub runner (Actions
[42233819507](https://github.com/bogkom/GhidrAssist/actions/runs/42233819507)),
the pinned bytes passed the 265-page check and extracted-text assertions
for physical folios 219/220/221. The runtime ledger publishes this
expected publisher checksum as provenance metadata but **does not**
authenticate any local/RAG-imported copy; do not silently substitute
a different file or infer hardware state from PDF content.
The final PR HEAD requires independent passing CI evidence.

**CI acceptance:** independent Java21 bitfield/page parser/source-ledger
and context-selection regressions; Java21 Overview; Ghidra 12.1.4
PUBLIC/Java25 full extension build; isolated real CodeBrowser/Xvfb
checking published field-page ledger and focused RAG. No local
Wyse/Precision or legacy Supervisor sessions and no private ECU411
firmware/project. GA-10 and GA-16 remain **PARTIAL** outside these
explicitly modeled fields and pages: broader register tables, verified
local document ingestion and folio/table correlation still require
separate evidence.


## 2026-11-09 — GA-06/10/16 bounded physical-page field-name witnesses

The MC68332UM publisher-PDF CI gate already pins SHA-256
`02c2cb99738dd45a785798bba3e7dcc34bb0d54fb5fba42900e6ecb8356bf28a`,
validates the 265-page document and maps printed Appendix D-5/D-6/D-7 to
physical PDF pages 219/220/221. A new, independent Java21
`HardwareBitfieldPageWitness` now correlates the existing 15
SIMCR/SYNCR field claim records with **literal field-name tokens on
their claimed physical folios**, without inspecting adjacent pages to
fill gaps. The official-PDF Actions job extracts the exact three pages
from SHA-checked publisher bytes and requires real source-text
witnesses for `SHEN` on physical page **219** and `STEXT` on page
**221**. Deterministic synthetic regressions also cover the other
nine discriminative names, wrong/missing folios, word-substring
attacks, oversized page text and generic CPU32 scope.

`MM`, `W`, `X` and `Y` are **SHORT_NAME_AMBIGUOUS** even if
those short strings appear in PDF prose. A literal name on a page
gives only `NAME_ON_CLAIMED_PAGE`: it is **not independent
verification** of the mask, register layout, reset values, printed
edition, CPU variant, runtime write, or active MM. Publisher SHA
validation is a separate CI gate; supplying arbitrary extracted text
to this pure Java inspector **never authenticates a local/RAG PDF**.

The inspector is bounded to 16 one-based physical pages and 256 KiB
text per page, emits immutable per-field rows with the actual matching
folio numbers, and has no document/network/Ghidra database access.
Runtime `HardwareBitfieldSourceLedger` remains clearly `CLAIM_ONLY`
until real local PDF authentication and page-region checks are
implemented. No user files, ECU411 firmware or OAuth are read or
modified. GA-06/10/16 remain PARTIAL; GA-08/13 retain their separate
Review/Apply/Undo protection track.


## 2026-11-09 — GA-06/10/16 SIMCR/SYNCR diagram bit positions and mask cross-check

Manual visual inspection of the SHA-pinned **publisher** MC68332UM
(Appendix **D-5, physical PDF 219** and **D-6, physical PDF 220**)
established the following independent reviewed register-diagram
positions. The profile values are then compared with masks derived
*from those bit positions*, rather than just finding a field name
somewhere in the PDF text:

| Register | Diagram page | Reviewed fields (MSB:LSB = profile mask) | Bits intentionally unmodeled |
|---|---|---|---|
| SIMCR | D-5 / PDF 219 | EXOFF 15=8000, FRZSW 14=4000, FRZBM 13=2000, SLVEN 11=0800, SHEN 9:8=0300, SUPV 7=0080, MM 6=0040, IARB 3:0=000F | `0x1430` |
| SYNCR | D-6 / PDF 220 | W 15=8000, X 14=4000, Y 13:8=3F00, EDIV 7=0080, RSTEN 2=0004, STSIM 1=0002, STEXT 0=0001 | `0x0078` (including status flags SLIMP/SLOCK) |

**Physical diagram page and prose source-page claim are deliberately
different fields.** For instance, the SUPV description is on PDF 220
while its **bit position is drawn on PDF 219**. Likewise RSTEN,
STSIM and STEXT are drawn on PDF 220 but their textual descriptions
continue on PDF 221. A test must not use the following description
folio as a substitute for the original diagram.

`HardwareBitfieldLayoutWitness` is a bounded, read-only, manually
reviewed 15-field reference. It compares independently computed masks
against the selected concrete MC68332 profile and requires the
characteristic bit-number header and **ordered diagram label row**
on each exact physical page. It distinguishes matching, missing,
mismatched or unexpected profile definitions and cannot independently
authenticate arbitrary caller-supplied extracted PDF text.

The existing official NXP PDF CI checks the immutable reviewed
SHA-256 `02c2cb99738dd45a785798bba3e7dcc34bb0d54fb5fba42900e6ecb8356bf28a`,
265 physical pages, and extracts exact pages 219–221; it now also
tests the ordered D-5/D-6 diagram rows and **all 15 masks** against
the separately reviewed bit positions on the *same pinned bytes*.
Java21 synthetic adversarial tests reject changed masks, omitted or
extra definitions, swapped/malformed diagram pages and unbounded text.

This is stronger source checking than a field-name match, but still
**not an automatic PDF image/layout parser, independent proof of
all prose semantics, MCU identity, reset value, actual register write
or active SIMCR/MM**. It does not authenticate local/RAG PDFs; the
runtime bitfield ledger remains clearly source metadata, not an
Apply authorization. No original firmware/project changes or
Wyse/Precision/Supervisor tests were performed.


## 2026-11-09 — GA-06/10/16 MC68332UM Table D-2 chip-select address witnesses

A separate read-only, bounded `HardwareSimChipSelectTableWitness` now
checks **26 device-specific register addresses** against Table D-2
SIM Address Map in the manufacturer manual, not merely names or general
SIM aperture claims. The reviewed source is the **same publisher**
MC68332UM SHA-256
`02c2cb99738dd45a785798bba3e7dcc34bb0d54fb5fba42900e6ecb8356bf28a`
with 265 pages; Table D-2 spans printed **D-4 / physical PDF 218**
and **D-5 / physical PDF 219**.

The exact reviewed rows are CSPAR0/1 (`$YFFA44/46`),
CSBARBT/CSORBT (`$YFFA48/4A`), and CSBAR0–10 / CSOR0–10,
at `$YFFA4C + 4*n` and `$YFFA4E + 4*n`. Each must appear
on its exact table folio and agree with the explicitly selected
MC68332 profile module, offset and 16-bit register metadata. The
page break is critical: **CSBAR4 at $YFFA5C is on D-4/PDF 218,
while CSOR4 at $YFFA5E is on D-5/PDF 219**. Neither matching a name
on another page nor a wrong address under an otherwise correct name
can satisfy the witness.

This is intentionally an exact source-row cross-check, not a full
register-field parser or bus simulation. Synthetic Java21 tests
exercise 26 valid row agreements, changed address/name semantics,
swapped/omitted folios, duplicate source rows, foreign CPU32 profile
and text bounds. The official Actions job validates the publisher
SHA and 265 physical pages **before** extracting physical PDF 218–221
and requiring all 26 witnesses from the real extracted text.
No local/RAG copy is authenticated by the parser.

**Limit:** this proves reviewed manufacturer **source-page address
rows** agree with selected metadata on the tested document. It
does **not** establish execution, pin assertion, CSPAR/CSOR
configuration, SIMCR/MM activation, CSBAR window presence on a
physical external bus, or permission to change Ghidra symbols or
memory blocks. Unmodeled device-specific registers and unverified
folio citations remain hypotheses; GA-06/10/16 stay PARTIAL.

## 2026-11-09 — SIM Table D-2 address/byte-width/access witnesses (GA-06/10/16)

The publisher `MC68332UM.pdf` Appendix **D-4** on physical PDF
page **218** contains SIM Table D-2 through `CSBAR4` at row
`$YFFA5C`. The continuation on Appendix **D-5** / PDF page **219**
starts with `CSOR4` at row `$YFFA5E`; `CSBAR8` and `CSOR8`
are therefore on **219**, whereas `CSPAR0`, `CSPAR1`,
`SYPCR`, `SWSR`, `PORTE0`, `DDRE`, `PFPAR` and
`CSBAR0` are on **218**. The pages were visually reviewed from
the official PDF before creating the independent source reference.

The crucial distinction: Table D-2 prints **aligned 16-bit row
addresses**. For lower-byte registers, the actual device-profile
address is **row + 1**. Thus SYPCR = `0xFFFA21` vs table row
`$YFFA20`, SWSR = `0xFFFA27` vs table row `$YFFA26`,
PORTE0 = `0xFFFA11` vs row `$YFFA10`. The status/register
width must not be fabricated from the row label: SYPCR/SWSR
are 8-bit; CSPAR0/1 and CSBAR/CSOR are 16-bit. The table marks
`S` supervisor-only and `S/U` configurable for selected
ports; this does not prove privilege or runtime status.

The bounded, **read-only** `HardwareSimD2RegisterWitness`
compares ten independent expected row/byte-offset/width/access/page
records against the selected concrete MC68332 profile and checks
that the corresponding field name occurs after exactly the table
row address, before the next printed `$YFFAxx` row (allowing
one wrapped label). A wrongly placed/missing folio or mismatched
profile definition cannot pass as complete. The official PDF CI
first validates the fixed publisher digest
`02c2cb99738dd45a785798bba3e7dcc34bb0d54fb5fba42900e6ecb8356bf28a`,
then extracts physical pages 218/219 from the **same** 265-page PDF
and executes source-table tests. Java21 synthetic regression covers
lower-byte offsets, different width/access, wrong/missing folios,
falsified row names and bounded input.

The matching row is a *publisher source address claim*, not
verification of a particular ECU configuration, runtime module
mapping/MM, initialized watchdog, active chip select, physical
memory layout, or authorization for Ghidra Apply. Generic CPU32
never inherits these MC68332-specific registers; no original
ECU411 firmware or user Ghidra project is accessed.

## 2026-11-10 — GA-06/10/16 exact paragraph meaning and pinned excerpt hashes

The existing public publisher PDF CI already verified the immutable SHA-256
of the 265-page MC68332UM Motorola 1995 edition, selected the physical
pages 219/D-5, 220/D-6 and 221/D-7, matched 15 bitfield diagram masks
and reviewed the SIM register-address Table D-2. The new independent
`HardwareManualFieldExcerptEvidence` demands substantially more than a
name token: each of the **15 SIMCR/SYNCR fields** must occur in its
expected descriptive section as a full **field heading plus a nearby,
independently reviewed phrase describing its meaning** on the exact
printed/physical folio, with the *separate* diagram PDF folio and source
page claim consistent with the MC68332 profile. For example, SIMCR/MM
is drawn on PDF 219 but described on PDF 220; SYNCR/STEXT is drawn on PDF
220 but described on PDF 221. W/X/Y short tokens require their full
descriptive headings, not generic letters in unrelated prose.

The official CI recalculates SHA-256 of the normalized, bounded extracted
paragraph fragments **only after authenticating the exact NXP-hosted PDF**.
`HardwareManualPublisherExcerptPins` holds 15 frozen reference excerpt
hashes from that independent official CI. Every new CI run must match
all 15, not merely find a familiar heading or auto-accept new publisher
bytes. Synthetic Java21 tests reject swapped or missing PDF folios,
wrong text, detached phrases, wrong profile masks, different indexed SHA,
extra/omitted fields and generic CPU32.

A new read-only `ga_mc68332_field_citations` RAG tool requires explicit
`device=MC68332`, exact indexed `filename`, `register=SIMCR|SYNCR`,
optional `field`, and the user's selected RAG library by default.
`RAGEngine.getIndexedPdfPagesEvidence` retrieves pages 219/220/221 in
**one** Lucene snapshot and rejects cross-folio path/SHA/library conflicts.
The tool compares the indexed heading/phrase and computed fragment hash
with the reviewed published reference and reports its printed/physical
folio, diagram PDF folio and both fragment hashes. Even a hash match is
labeled `INDEXED_TEXT_ONLY_NOT_CURRENT_PDF_AUTHENTICATION`: indexed
text might be stale or forged, and does not by itself establish local
PDF bytes, manual edition, MCU applicability or executed MM/VBR/ISR.
Current-file opening remains subject to the existing SHA recheck.

No original ECU411 firmware, production Ghidra projects, user RAG corpus,
OAuth, Wyse/Precision tests or historical Supervisora queue are touched.
Java21 source/view CI, pinned publisher PDF CI and complete Ghidra 12.1.4
PUBLIC Java25 build / synthetic real-Ghidra regression are required.
GA-06/10/16/18 remain PARTIAL; GA-14 deferred.


## 2026-11-10 — MC68332 SYPCR, PICR and PITR: 10 additional source fields

The pinned NXP-hosted MC68332UM (Motorola 1995, publisher SHA-256
`02c2cb99738dd45a785798bba3e7dcc34bb0d54fb5fba42900e6ecb8356bf28a`)
has 265 pages. A reviewed visual comparison of the **original register
diagrams**, separately corroborated by the publisher-pinned PDF CI,
identifies the following 10 fields. These folios are one-based physical
PDF pages, not software-emitted chapter numbers.

| Register, actual width and internal offset | Printed/physical diagram and description folio | Field / independently reviewed mask | Bits without a writable meaning |
|---|---|---|---|
| SYPCR, **8 bits**, +0x0A21 | D-10 / PDF **224** | SWE 0x80; SWP 0x40; SWT[1:0] 0x30; HME 0x08; BME 0x04; BMT[1:0] 0x03 | none inside the 8-bit register; diagram bits 15:8 are **NOT USED** |
| PICR, **16 bits**, +0x0A22 | D-11 / PDF **225** | PIRQL[2:0] 0x0700; PIV[7:0] 0x00FF | 0xF800 — unimplemented bits 15:11 |
| PITR, **16 bits**, +0x0A24 | D-11 / PDF **225** | PTP 0x0100; PITM[7:0] 0x00FF | 0xFE00 — bits 15:9 not used |

The register addresses and widths were independently supported by the
existing SIM Table D-2 physical PDF 218 (printed D-4) CI lane.
**The register location source folio and the field-diagram folio are
separate:** the existing register `sourcePage` D-4 entry is kept to
preserve the Table D-2 address verification; each new bitfield has its
exact D-10/D-11 descriptive source folio. The historic 15-field
SIMCR/SYNCR source witness remains isolated; the 10 new fields are
reviewed by `HardwareSimProtectionTimerWitness` and its own CI gate.

The SYPCR register can be **written once following power-on or reset**.
The selected MC68332 profile now represents that source-backed whole-register
constraint explicitly as `WritePolicy.WRITE_ONCE_AFTER_RESET`, in addition to
retaining the write-once flag on all six documented fields. This is metadata
about the programming rule only: it does not assert that a first write was
reached or accepted, current watchdog state or an actual timeout. The apparent reset bits are not used to populate automatic
reset-value assertions (e.g. SWP and PTP depend on MODCLK conditions).
PICR vector fields do **not** imply interrupt enablement or an active
ISR. PITR modulus and prescaler do **not** prove a running timer.
Unmodeled bits are never decoded; SWSR is a distinct 8-bit watchdog
service register, not a bitfield-based control word.

The existing read-only `ga_mc68332_field_citations` native RAG tool
now additionally supports `register=SYPCR|PICR|PITR`, still requiring
explicit `device=MC68332` and an exact filename. The entire pair
of PDF pages 224/225 is read under one Lucene snapshot and checked for
identical index-time source SHA, path and library. A per-field source
candidate includes mask, excerpt digest, precise printed/physical page
and full descriptive heading. The output explicitly says
`INDEXED_TEXT_NOT_CURRENT_FILE_AUTHENTICATION`, i.e. a matching
string or an indexed document hash does not authenticate the current
local PDF or any hardware activity.

Java21 adversarial regressions check page swaps, forged descriptions,
bitfield mask drift, omitted/extra fields, wrong widths, SYPCR
write-once caveats, generic CPU32, and stale/cross-library RAG pages.
The independent official publisher PDF CI downloads and authenticates
the original 265-page bytes before checking D-10/D-11 source prose.
All tests use synthetic data, GitHub Actions, and isolated Ghidra only:
no real ECU411 firmware, user Ghidra project, OAuth, or paused
Wyse/Precision/Supervisor tests are touched. GA-06/10/16 remain PARTIAL.


### Exact source-excerpt fingerprints (additional D-10/D-11 guarantee)

The publisher-PDF CI lane, after validating the original NXP-hosted
265-page MC68332UM SHA-256, matched all ten full heading/meaning sections
on printed **D-10/D-11** (physical PDF **224/225**) and independently
computed a **SHA-256 of each normalized, bounded field-description
excerpt**. Those ten originally checked SHA-256 values are frozen in
`HardwareSimProtectionTimerPublisherPins` and **rechecked at every new
official PDF workflow run**; they are not updated automatically when a
website or text extraction changes. The corresponding Java21 synthetic
fixtures must NOT match the genuine publisher excerpts by accident.

The read-only native `ga_mc68332_field_citations` tool now reports both
the SHA-256 computed from the indexed excerpt and the frozen
publisher-origin excerpt SHA-256, plus
`MATCHES_PINNED_EXCERPT` and the global ten-row status. Even a match
cannot prove that arbitrary Lucene text, the current on-disk PDF or
real MCU execution is independently authenticated. The full manual
PDF digest remains pinned separately in official publisher CI and in
index-time RAG metadata; the two cannot be conflated.


## 2026-11-10 — fail-closed sourced bitfield public-result consistency

GA-10 public FieldEvidence now rejects zero masks, invalid/bidirectional
field names, values exceeding the shifted source mask and missing or
ambiguous numeric physical PDF page claims. Public DECODED Result records
must contain a complete word of the claimed width (8/16/32), unique
non-overlapping source fields, exact values derived from that static word,
and a precise complement mask for all uninterpreted register bits. Non-DECODED
statuses cannot publish fabricated interpreted fields or an untyped-bit
remainder. The same consistency checks apply when a public source report
is constructed directly, not merely when decode() produced the record.
This does not independently authenticate a local manual, claim executed
writes or establish active MC68332 register state. Java21 deterministic
adversarial tests and full Java25/Ghidra 12.1.4 PUBLIC CI are required.

## 2026-11-10 — GA-06/10/16: read-only publisher-source report integrity

Three **existing** source-only report types now fail closed when independently
constructed public rows contradict their claimed publisher evidence:

- `HardwareBitfieldPageWitness`: canonical 15-entry MC68332 SIMCR/SYNCR
  field identity/order, masks, physical source-page ranges, short-name
  ambiguity, sorted distinct in-range matched pages and exact
  `matched/missing/ambiguous` counters. A generic CPU32 report cannot
  inherit the selected MC68332 publisher URL/edition/SHA pin.
- `HardwareBitfieldLayoutWitness`: canonical 15 independently reviewed
  SIMCR/SYNCR diagram bit positions and mask/state consistency, exact
  `matches/mismatches/missing` counts, bounded row and unreviewed-field
  inventory, and a separate claimed description folio rather than
  conflating it with the diagram folio.
- `HardwareSimProtectionTimerWitness`: canonical 10 reviewed
  SYPCR/PICR/PITR masks, source folios and source-field ordering; exact
  matched-count checking and an actual SHA-256 digest of each **bounded**
  positive excerpt. The prior public row guard accepted any syntactically
  valid digest string without checking its relationship to the excerpt.
  The expected publisher SHA/edition cannot be forged in a current
  MC68332 report; historical source-only uncertainty remains explicit.

These are Java record-consistency and snapshot guards. They **do not**
authenticate the origin of caller-supplied strings. A copied/made-up
PDF page that happens to match the expected text is still not proven to
be the publisher PDF. The separate GitHub Actions official
`MC68332UM.pdf` job must download and check the **whole document**
(265 PDF pages, fixed SHA-256
`02c2cb99738dd45a785798bba3e7dcc34bb0d54fb5fba42900e6ecb8356bf28a`)
before extracting physical pages 219–221 and 224–225. The fixed
publisher excerpt pins remain independently checked. Exact-head Java 21
adversarial tests, pinned PDF job and complete Java 25/Ghidra 12.1.4
PUBLIC extension CI gate integration. No register renames, inferred
SIMCR/MM activation, PIT interrupt firing, physical MMIO map, original
ECU411 firmware modification or unattended Apply is introduced.
GA-06/10/16 remain PARTIAL.

## 2026-11-27 — match printed publisher folio structurally, not by body substring

The 15 SIMCR/SYNCR field-heading and nearby-description witnesses remain
static, source-only claims. `HardwareManualFieldExcerptEvidence` now calls
the existing bounded `ManualPrintedPage.fromText` on the **original
line-preserving extracted PDF page** and requires an unambiguous
`PDF_TEXT_HEADER_CANDIDATE` matching the reviewed D-5/D-6/D-7 folio.
Only after that identity gate does it use canonicalized page text to
correlate reviewed headings and nearby meaning.

Previously `text.contains("D-6")` could match a cross-reference in the
body of a physical page with a D-5 header, falsely accepting the page
identity. Java 21 negative controls now insert exactly that spoofed body
reference, conflicting headers, and an independent valid D-6 footer.
The official SHA-pinned MC68332UM PDF workflow compiles the shared
printed-folio validator and exercises the real 265-page publisher source.
A matching text header is not itself authentication: GitHub Actions'
independent whole-PDF SHA-256, physical-page and excerpt checks still
define the bounded external evidence. No firmware execution,
SIMCR/MM latch, physical chip select or Review/Apply inference follows.
GA-06/10/16 remain PARTIAL until their separate criteria are accepted.

## 2026-12-03 — consistent public field-excerpt and chip-select source receipts

The public GA-06/10/16 field citation constructor now accepts positive
candidate text only when it is a canonical, bounded slice starting with
the corresponding reviewed heading, ending with its reviewed nearby
meaning, containing at most the existing 410-character intervening text,
and carrying a matching SHA-256 without malformed UTF-16. A different
field's self-hashed excerpt or excessive span does not become a positive
citation. The MC68332 report also refuses positive rows with a conflicting
supplied index-time digest. Invalid digest metadata is rendered UNKNOWN,
never injected into report markup. This retains the exact publisher
excerpt pins and the existing explicit selected-device gate.

The Table D-2 address witness now refuses duplicated register rows across
physical PDF pages 218 and 219 as well as within a page. An otherwise
matching expected row cannot hide a contradictory or repeated off-page
entry. Existing 26 canonical register names, offsets and folios are
unchanged.

Deterministic Java21 tests check rehashed foreign/oversize/malformed
excerpts, inconsistent source claims, invalid digest metadata, and exact
or contradictory duplicates in both cross-folio directions. The existing
publisher-byte and 15 excerpt SHA-256 verification / 26 table-row CI
remain independent acceptance gates. These are source consistency checks,
NOT evidence of authenticity of arbitrary caller-supplied text, MCU
identity, active chip-select wiring, latched MM or firmware execution.
No new profile is imported and no Program edits are authorized.
GA-06/10/16 remain PARTIAL pending the remaining verified profile and
bitfield coverage.


## 2026-12-08 — MC68332 RSR reset-status source fields (GA-10/16)

The official NXP-hosted MC68332UM (Motorola 1995) was visually checked at
printed D-7 / physical PDF page 221. RSR is the 8-bit register at +0x0A07.
Seven status fields are modeled: EXT 0x80, POW 0x40, SW 0x20, HLT 0x10,
LOC 0x04, SYS 0x02 and TST 0x01. Diagram bit 3 remains uninterpreted.
The manual states that RSR records reset-source status and writes have no
effect; no fixed reset value is therefore invented.

A separate HardwareSimResetStatusWitness checks exact register geometry,
READ_ONLY policy, D-7/PDF221 field citations, diagram identity and bounded
field-specific semantic tokens. The official publisher workflow verifies the
already-pinned full MC68332UM SHA-256 before extracting page 221 and executing
the witness. The bitfield decoder can interpret a complete static RSR byte but
labels it reset-cause STATUS only; it does not claim the byte was read from
live hardware or identify an actually executed reset.

The native ga_mc68332_field_citations RAG surface now accepts register=RSR
through a dedicated one-page citation view. It requires explicit MC68332,
one indexed PDF page 221, one consistent index digest/path/library and the
publisher SHA at index time. Indexed text remains
INDEXED_TEXT_NOT_CURRENT_FILE_AUTHENTICATION and does not establish current
PDF bytes, runtime reset cause, executed RESET, active VBR/ISR, physical
mapping or Review/Apply authority. GA-10/16 remain PARTIAL.


### Frozen RSR publisher excerpt pins

The seven normalized RSR field excerpt SHA-256 values are frozen from
GitHub Actions run 47994234383 on exact head
`cad5a3710587ea524f5bc5c3f33f3a50d2685fb4`, after the workflow had
validated the complete 265-page publisher PDF SHA-256 and extracted physical
page 221. `HardwareSimResetStatusPublisherPins` lets source and RAG reports
state per-field indexed-vs-publisher excerpt equality without treating that
comparison as current-file authentication or runtime reset evidence. The
publisher workflow must continue to match all seven pins; they are not
auto-updated on source drift.


## 2026-12-08 — MC68332 Port E/F D-8/D-9 sourced fields (candidate package)

The publisher-hosted MC68332UM (Motorola 1995) was visually reviewed at
printed D-8/D-9, physical PDF pages 222/223. Existing profile register
geometry is unchanged. Eight 8-bit registers gain complete source-page field
inventories: PORTE0/PORTE1 (PE7..PE0), DDRE (DDE7..DDE0), PEPAR
(PEPA7..PEPA0), PORTF0/PORTF1 (PF7..PF0), DDRF (DDF7..DDF0) and PFPAR
(PFPA7..PFPA0). All 64 masks are single bits 0x80..0x01.

PEPAR assignment meanings follow the D-8 Port E table:
SIZ1, SIZ0, AS, DS, RMC, AVEC, DSACK1, DSACK0 for bits 7..0. PFPAR follows
the D-9 Port F table: IRQ7..IRQ1 and MODCLK. Register address/access citations
remain the independently verified Table D-2 D-4/PDF218 metadata; each new
field carries its own D-8/PDF222 or D-9/PDF223 source folio.

Reset values are deliberately not promoted in this package: PORT latch reset
is U and PEPAR/PFPAR depend on DATA8/DATA9; even DDRE/DDRF zero diagrams are
left as source prose rather than automatic runtime state. A complete observed
byte may be decoded only for explicitly selected MC68332. Decoder summaries
label data, direction and assignment values as static candidates and do not
establish physical pin logic, active output direction, bus-control assertion,
IRQ activity or MODCLK.

HardwareSimPortFieldWitness independently checks eight register offsets,
widths, exact eight-field masks/names/pages, ordered D-8/D-9 diagram labels,
data-latch and direction semantics, and both assignment tables. The official
publisher workflow first authenticates the complete 265-page PDF SHA-256,
then extracts physical pages 222/223 and runs the same witness. Caller-supplied
text alone remains unauthenticated. GA-10/16 remain PARTIAL pending exact-head
CI and later citation/RAG expansion.


### Indexed RAG citation boundary for Port E/F

The read-only native ga_mc68332_field_citations surface is extended for
PORTE0/PORTE1/DDRE/PEPAR/PORTF0/PORTF1/DDRF/PFPAR. It requests physical
pages 222 and 223 together, requires one consistent index path/library/SHA,
requires the MC68332 publisher SHA at index time, and reruns the complete
eight-register structural Port witness before publishing any field.

The view can filter to one reviewed field and reports its source mask, meaning
and exact D-8/D-9 folio. No per-field frozen publisher excerpt hash is claimed
by this candidate package; the output is explicitly
INDEXED_TEXT_STRUCTURAL_SOURCE_NOT_CURRENT_FILE_AUTHENTICATION. A matching
indexed page therefore does not prove current on-disk PDF bytes, physical pin
levels, active pin direction, asserted bus control, IRQ/MODCLK activity,
firmware execution or Apply authority.


## 2026-12-08 — Port E/F publisher excerpt pinning candidate

D-8/D-9 do not provide a separate prose paragraph for each PE/PF or DDE/DDF
bit. Therefore the next GA-10/16 source-authentication layer deliberately
does **not** invent 64 per-field prose excerpts. It derives exactly 22 source
units after the existing 8-register/64-field structural witness succeeds:

- six contiguous register semantic excerpts: PORTE, DDRE, PEPAR, PORTF, DDRF,
  PFPAR;
- sixteen exact pin-assignment table rows: PEPA7..PEPA0 and PFPA7..PFPA0.

Each unit is normalized with the same bounded PDF-text rules and SHA-256
hashed. In the first CI phase these hashes are only printed as candidates
after the full 265-page publisher PDF SHA-256 has already matched. They are
not yet trusted constants. A follow-up commit in the same PR must freeze
reviewed values and rerun exact-head CI before any RAG surface may claim
publisher excerpt equality. This preserves the distinction between the 64
diagram masks, six shared register semantics and sixteen individually printed
assignment rows.


## 2026-12-08 — frozen publisher excerpts for Port E/F

The candidate phase was completed without auto-accepting its own output.
GitHub Actions run **48010703187** on exact head
`bcfc2aa1adb54e9e80030da96cc977a83fde2e67` first authenticated the
NXP-hosted 265-page MC68332UM as SHA-256
`02c2cb99738dd45a785798bba3e7dcc34bb0d54fb5fba42900e6ecb8356bf28a`,
then extracted physical PDF 222/223 and produced exactly six clean
register-semantic excerpts plus sixteen assignment-table rows. Those
22 reviewed SHA-256 values are now frozen in
`HardwareSimPortPublisherPins`.

The semantic pins are register-level for PORTE, DDRE, PEPAR, PORTF, DDRF
and PFPAR. This is intentional: D-8/D-9 do not contain independent prose
paragraphs for every PE/PF or DDE/DDF bit. The per-bit names and masks remain
covered by the separate 64-field diagram witness. PEPAR/PFPAR additionally
have sixteen individually printed assignment-row pins, preserving the exact
field -> port pin -> control signal relationship.

The indexed RAG citation view now requires a complete 22-unit text extraction
in addition to the existing one-document, publisher-SHA-at-index and
64-field structural gates. It reports both indexed and frozen excerpt hashes,
but pin equality is **not** treated as current-file authentication. Synthetic
source can intentionally reproduce an assignment row and therefore match its
hash; the output remains `INDEXED_TEXT_NOT_CURRENT_FILE_AUTHENTICATION`.
No physical pin level, active direction, bus-control/IRQ/MODCLK state,
firmware execution or Apply authority follows from these hashes.


## 2026-12-10 — SYPCR direct-byte source evidence in Analyze/RAG

The already sourced MC68332 SYPCR profile remains an **8-bit** register at
`$YFFA21` with the D-10/PDF224 SWE, SWP, SWT, HME, BME and BMT fields and
the whole-register `WRITE_ONCE_AFTER_RESET` programming rule. Analyze now
retains a literal only for an exact direct full-register immediate operation;
for SYPCR that means `MOVE.B #imm,$YFFA21`. A word write, partial/derived
value, indirect destination or unknown value does not acquire a sourced SYPCR
literal.

SYPCR is included in the focused initialization evidence and can be selected
by `#hardware SYPCR`. Its source line decodes a complete byte with the
existing sourced bitfield decoder and explicitly states that watchdog
enablement and the first accepted write are **NOT PROVEN**. The 8-bit value is
not inserted into the separate 16-bit SIMCR/CSBAR/CSOR/CSPAR word-consensus
snapshot. Generic CPU32 remains address-survey only and receives no MC68332
bit meaning.

The real Ghidra 12.1.4 CodeBrowser fixture contains an isolated
`MOVE.B #$AC,($00FFFA21).L; RTS` source. The regression requires the
production scanner, Full Evidence, three-part Overview and focused RAG to
agree on that one static source while refusing SIMCR MM/IARB leakage. This is
not proof that the instruction executed, that SYPCR accepted its first write,
or that the watchdog/halt/bus monitors are active.


## 2026-12-10 — PICR/PITR direct-word periodic interrupt/timer source evidence

The already sourced MC68332 PICR and PITR definitions remain 16-bit,
supervisor read/write registers at `$YFFA22` and `$YFFA24`. Their reviewed
D-11/PDF225 fields are PICR PIRQL/PIV and PITR PTP/PITM. Analyze now includes
these two registers in the focused initialization evidence and retains a
literal only for an exact direct full-register immediate `MOVE.W`. Partial,
indirect, derived or unknown writes remain UNKNOWN.

The Full Evidence source line uses the existing sourced bitfield decoder and
retains its explicit caveat: PICR/PITR constants do **not** establish an active
interrupt, selected vector, ISR execution, a running periodic timer or its
actual period. Focused `#hardware PICR` and `#hardware PITR` retrieval
selects those static source rows without promoting them into VBR/ISR runtime
evidence. Generic CPU32 remains address-survey only and receives no MC68332
field interpretation.

The real Ghidra 12.1.4 CodeBrowser fixture adds two disconnected source
functions: `MOVE.W #$07FF,($00FFFA22).L; RTS` at source PC `0x74` and
`MOVE.W #$01A5,($00FFFA24).L; RTS` at `0x94`. Regressions require the
production scanner, Overview, Full Evidence and focused RAG to agree on
PIRQL=7/PIV=0xFF and PTP=1/PITM=0xA5 while preserving the no-active-IRQ/timer
caveat and refusing SIMCR MM/IARB leakage.

## 2026-12-10 — Port E/F full-byte source evidence in Analyze/RAG

The already source-reviewed MC68332 Port E/F definitions are now exposed in the
focused Hardware Analyze surface when, and only when, the Listing contains an
exact direct full-register immediate byte write. The eight supported registers
are `PORTE0`, `PORTE1`, `DDRE`, `PEPAR`, `PORTF0`, `PORTF1`,
`DDRF` and `PFPAR`; each requires `MOVE.B #imm,<exact register>`.
Word writes, derived/indirect destinations and unknown literals remain
uninterpreted source observations.

The existing sourced decoder is reused without adding new bit meanings.
Data-register bytes are static latch candidates only, direction bytes are
static direction-bit candidates only, and assignment bytes are static
pin-function candidates only. No source line establishes physical pin logic,
active output direction, bus-control assertion, IRQ activity or MODCLK state.

The three-part Overview reports the eight Port E/F source sites as one explicit
data/direction/assignment category. The local Hardware RAG selector recognizes
all eight register names and returns only matching source sites for focused
queries; it does not merge unrelated Port E/F writes into one active hardware
state. Existing D-8/D-9 structural witnesses, 22 frozen publisher excerpt
units and native `ga_mc68332_field_citations` source checks remain the
independent documentation provenance gates.

The real Ghidra 12.1.4 CodeBrowser fixture contains eight isolated
`MOVE.B` instructions, one per register, and verifies literal retention,
register-specific field decoding, static-only caveats and focused RAG
isolation. This is synthetic static firmware evidence only; it does not modify
private firmware or authorize Review/Apply.

## 2026-12-10 — RSR read/reference evidence without a fabricated status byte

The already source-reviewed MC68332 Reset Status Register (RSR) remains
separate from initialization-register evidence. Hardware Analyze now publishes
an explicit read-only status section when the Listing/XREF inventory contains
an RSR address reference. A direct raw-binary fallback is deliberately narrow:
only an exact byte `MOVE.B` from the absolute RSR source address is admitted
when Ghidra has not yet materialized the XREF. Arbitrary constants and wider
reads are not promoted to RSR evidence.

The source instruction does **not** supply an RSR value. Analyze therefore
reports the runtime RSR byte and actual reset cause as UNKNOWN and never
decodes EXT/POW/SW/HLT/LOC/SYS/TST from a source operand. RSR stays outside
`isInitializationRegister`, direct-literal write counts, MM/CS consensus and
configuration comparison. For an explicitly selected MC68332 the report also
states that RSR is READ_ONLY and writes have no effect; generic CPU32 survey
mode retains only the address-reference hypothesis.

The three-part Overview counts RSR Listing/XREF references separately from
initialization sites and writes. The local Hardware RAG selector can focus the
RSR source PC while preserving the UNKNOWN/reset-cause caveat. The existing
D-7/PDF221 witness, seven frozen publisher excerpt pins and native
`ga_mc68332_field_citations` RSR view remain the independent source-meaning
and provenance path.

The real Ghidra 12.1.4 CodeBrowser fixture contains
`MOVE.B ($00FFFA07).L,D0 ; RTS` in a separate synthetic function and requires
the production scanner, Overview, Full Evidence and focused RAG to retain its
source location while publishing no reset-status field values. This is static
firmware-source evidence, not a device readback, runtime reset history or new
Review/Apply authority.

## 2026-12-10 — MC68332 SWSR service-sequence publisher witness

The MC68332 User's Manual source has been independently reviewed before
wiring product behavior. Printed **4-6** / physical PDF page **46** specifies
the software-watchdog service order as a write of `$55` to SWSR followed by
a write of `$AA`; both writes must occur before timeout and in that order,
while arbitrary instructions may occur between them. Printed **D-11** /
physical PDF page **225** identifies SWSR at `$YFFA27`, states that a service
sequence is required when the software watchdog is enabled, and states that
SWSR reads return `$00`.

`HardwareSimWatchdogServiceWitness` is a source-only gate. It requires the
existing concrete MC68332 SWSR geometry (offset +0x0A27, 8 bits, supervisor
access), both exact physical pages, the ordered `$55 -> $AA` source text,
and the D-11 address/read-zero semantics. Its Java inspector does **not**
authenticate arbitrary caller text. The official GitHub Actions lane first
downloads the complete 265-page NXP-hosted manual and requires the already
pinned SHA-256 before extracting pages 46 and 225 and invoking the witness.

This package deliberately does not yet reinterpret firmware writes. A later
Analyze integration may label source-side `$55/$AA` writes only after this
publisher gate passes, and must keep them static candidates: no SWE=1,
instruction execution, timing-before-timeout, successful service, watchdog
reset or hardware readback may be inferred.

## 2026-12-10 — SWSR 55-AA source-order candidates in Analyze/RAG

The publisher-reviewed SWSR service semantics are now connected to Hardware
Analyze without treating SWSR as an initialization/configuration register or
as a bitfield word. The scanner already retains exact direct SWSR writes from
the Listing/XREF inventory. Full Evidence presents those sources in a separate
watchdog-service section.

A `55-AA SOURCE-ORDER CANDIDATE` is deliberately narrower than "watchdog
serviced". It is emitted only when two **adjacent SWSR writes** in source-PC
order belong to the same recognized Ghidra function **and the same exact SWSR
MM-window address**, the first has an exact full-byte literal `$55`, and the
second has `$AA`. Arbitrary non-SWSR
instructions may occur between those write instructions, matching the manual's
source-level sequence description. Another SWSR write between them, reversed
`$AA->$55`, different functions, a cross-MM0/MM1 SWSR address pair, unknown
function ownership, or an unknown literal does not form a candidate.

Even a retained `$55->$AA` pair proves none of the dynamic requirements:
instruction execution, feasible control flow, SWE=1, completion before timeout,
successful service, avoidance of watchdog reset, or any device readback.
SWSR therefore remains outside the initialization-site count, sourced bitfield
decoder, MM/CS consensus and configuration-state claims. The `$55->$AA`
meaning is applied only after explicit MC68332 selection; generic CPU32 survey
mode retains SWSR-address/literal source rows but refuses device-specific
service-sequence semantics. The Overview reports only its separate source-site
count; exact pair evidence remains in Full Evidence.

Focused `#hardware SWSR` RAG can retrieve the SWSR source rows and the same
static-candidate caveat without mixing SYPCR or RSR evidence. The real Ghidra
12.1.4 fixture contains one `MOVE.B #$55,SWSR ; NOP ; MOVE.B #$AA,SWSR`
function and one independent reversed `$AA->$55` function. Regressions require
four retained SWSR writes but exactly one source-order candidate. The existing
publisher-SHA/PDF-page `HardwareSimWatchdogServiceWitness` remains the
independent source-authentication gate for the `$55->$AA` service semantics.

## 2026-12-10 — SIM Table D-2 auxiliary geometry-only Analyze/RAG evidence

Nine already publisher-reviewed SIM Table D-2 rows are now exposed as a
separate geometry/provenance category: `SIMTR`, `SIMTRE`, `TSTMSRA`,
`TSTMSRB`, `TSTSC`, `TSTRC`, `CREG`, `DREG` and `PORTC`. The canonical
`HardwareSimAuxGeometryEvidence` view requires the exact MC68332 profile
address, width, access class and physical PDF page 218 for every row and
publishes an empty view for generic CPU32.

This category is intentionally weaker than initialization evidence. It does
not assign bitfields, reset values, test-mode behavior, control semantics or
runtime values, and it does not prove execution or live SIM state. Matching
firmware references remain visible in Full Evidence and focused RAG as
`GEOMETRY ONLY` rows.

The shared geometry-only scope excludes these nine rows from unified startup
configuration evidence and from function-role proposals. They are also
removed from the catch-all `Other MCU register references` count when the
MC68332 profile is explicitly selected. Generic CPU32 retains only the
underlying unverified address-reference survey and does not inherit the
MC68332 geometry interpretation.

The real Ghidra 12.1.4 fixture contains nine isolated direct sources, one per
row. Regressions require all nine source sites, a `9 of 9` canonical geometry
summary, zero startup/configuration leakage, zero function-role promotion and
focused RAG isolation for both `SIMTR` and the mixed-width/access `PORTC`
case. The independent `HardwareSimD2RegisterWitness` remains the publisher
Table D-2 source-authentication gate.

## 2026-12-10 — complete disjoint SIM evidence partition audit

The concrete MC68332 profile currently models 50 SIM rows. Analyze now runs a
fail-closed partition audit before publishing the profile: every modeled SIM
register must belong to exactly one evidence class. The canonical distribution
is 37 initialization rows, one read-only status row (RSR), one watchdog-service
row (SWSR), two shared CSPAR pin-assignment rows and nine auxiliary
geometry-only rows.

An unclassified SIM row or a row matching more than one class aborts the
selected-device audit instead of silently falling through to a misleading
reporting path. Generic CPU32 publishes no MC68332 partition.

`50 of 50` is **source/presentation completeness only**. It does not mean all
registers have decoded bitfields or reset values, and it does not prove
instruction execution, register contents, active MM, chip-select assertion,
physical pin state, watchdog service or live hardware state. Existing
publisher witnesses remain the authority for each category's source meaning.

The dependency-free Java 21 regression freezes the 37/1/1/2/9 distribution,
and the real Ghidra 12.1.4 CodeBrowser regression requires the same partition
summary in Full Evidence while exercising the existing synthetic SIM sources.

## 2026-12-10 — complete MC68332 device evidence partition audit

The concrete MC68332 profile currently contains 237 modeled register rows:
50 SIM, 3 TPURAM, 64 QSM and 120 TPU. Hardware Analyze now validates the
entire selected-device profile before publishing it. Every row must belong to
exactly one evidence class: 38 initialization rows (including TRAMBAR), one
read-only status row, one watchdog-service row, two CSPAR pin-assignment rows
and 195 geometry-only rows.

The device-wide audit re-runs the existing canonical SIM, TPURAM, QSM and TPU
geometry/profile guards before classifying. A missing row, profile drift,
unclassified register or overlapping evidence class fails closed. Generic
CPU32 publishes no MC68332 device partition.

`237 of 237` proves only source/presentation classification completeness. It
does not establish that every register has decoded bitfields or reset values,
and it does not prove execution, register contents, active MM, chip-select
assertion, peripheral state, pin state, watchdog service or live hardware
behavior.

The dependency-free Java 21 regression freezes both module totals and the
38/1/1/2/195 class distribution. Real Ghidra 12.1.4 must publish the same
summary in Full Evidence while exercising the existing synthetic hardware
sources.

## 2026-12-11 — direct TPU/QSM register-name focused RAG

The complete MC68332 profile partition already classifies all 120 TPU and 64
QSM rows. Focused Hardware RAG now accepts the modeled register name itself
as sufficient focus. Queries such as `#hardware CFSR0`, `#hardware HSRR1`,
`#hardware CPR0` or `#hardware CR15` no longer require a separate `TPU`,
`QSM`, `QSPI` or queue keyword before the selector enters the exact
register-site path.

This changes retrieval only. It does not add bitfield semantics or runtime
state to geometry-only rows. TPU/QSM control and queue/parameter references
remain source geometry with the existing access/source-page metadata and
`runtime ... state UNKNOWN` caveats.

The dependency-free selector regression covers direct names from several TPU
families plus a direct QSM queue name, then audits **all 237 modeled MC68332
register rows**: a query containing only `#hardware <register-name>` must enter
the exact-site `COMPLETE REPORT SCAN` path for every profile row. This is a
retrieval-vocabulary completeness check, not a claim that every row has
bitfield semantics.

The real Ghidra 12.1.4 fixture adds a CFSR0 `MOVE.W` geometry source and
requires `#hardware CFSR0 geometry` to return only that source without
TPUMCR/parameter leakage; the existing CR15 fixture is also queried directly
without a QSM keyword.

## 2026-12-11 — bounded CFG refinement for SWSR 55-AA source pairs

The existing SWSR source-order candidate is now refined with the same bounded
intraprocedural CFG path model already used for static MMIO write relations.
This is a second, strictly static evidence layer: source order remains the
prerequisite, while the CFG relation is reported as `MAY_55_PRECEDE_AA`,
`MAY_BOTH_DIRECTIONS_IN_CYCLE`, `NO_55_TO_AA_PATH_IN_MODELED_CFG`, or
`UNKNOWN_CFG`. A missing/stale relation never defaults to a positive path.

SWSR relations are carried through a dedicated structured channel and do not
enter startup/configuration evidence, the source-only configuration CSV,
function-role proposals, Review/Apply, or MM/CS consensus. Generic CPU32 still
does not apply MC68332 55-AA service semantics.

Even `MAY_55_PRECEDE_AA` proves only that the bounded modeled CFG contains a
directed path between two static instruction addresses. It does not prove that
the path is feasible at runtime, that either instruction executes, SWE=1,
service-before-timeout timing, successful watchdog service, reset avoidance,
or live hardware state. Unknown calls, computed flow, graph gaps and search
limits keep the pair UNKNOWN. The real Ghidra 12.1.4 fixture requires the
existing `55 -> NOP -> AA` source function to publish exactly one bounded
`MAY_55_PRECEDE_AA` refinement while the reversed AA->55 function remains
outside source-order candidate semantics.

## 2026-12-11 — canonical profile-backed focused RAG vocabulary

Focused Hardware RAG no longer maintains separate hand-written regex catalogs
for SIM, TPU and QSM register names. The exact register vocabulary is derived
from the same explicit 237-row `HardwareProfiles.mc68332()` profile used by
Hardware Analyze, with VBR added separately because it is a CPU control
register rather than a memory-mapped MC68332 profile row.

Query extraction is exact-token based. Report-site matching first identifies
the row's first canonical register token and only then compares it with the
requested set. A register name appearing later in an operand, comment or
assembly fragment cannot relabel a different register row.

The dependency-free Java 21 regression now builds one adversarial report
containing all 237 modeled register names simultaneously. Every direct
`#hardware <register>` query must return exactly one matching source site and
the correct PC. Additional prefix-family checks cover RR1/RR10..15,
TR1/TR10..15, CR1/CR10..15 and TPU_CH1/TPU_CH10..15, plus an embedded-name
negative case where a QSMCR row mentions CR15 later in its text.

This is retrieval hardening only. It does not add bitfield semantics, runtime
state, device identity, execution, peripheral activity or Review/Apply
authority.

