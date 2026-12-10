# Source-backed MC68332 profile metadata (incremental)

The selected MC68332 profile is an **explicit hardware hypothesis**, not processor identification from Ghidra's `68000:BE:32:CPU32` language. Generic CPU32 has no peripheral modules.

## Source and positions

Authoritative input: [MC68332 User's Manual](https://www.nxp.com/docs/en/user-guide/MC68332UM.pdf), **Appendix D**. Printed and physical PDF page numbers differ:
- Table D-1 on printed **D-1**, PDF **215**: module apertures, namely SIM 128, TPURAM control 64, QSM 512, TPU 512 bytes. All stored as module metadata; memory Review/Apply now reads these definitions, instead of maintaining independent size constants.
- Table D-2 on printed **D-4 / D-5**, PDF **218 / 219**: SIM registers and supervisor/S/U access. It contains `RSR` in the **low byte at `$YFFA07`**, not as a word at `$YFFA06`. `PICR` and `PITR` are catalogued at `$YFFA22` and `$YFFA24`.
- SIMCR printed D-5/D-6, PDF 219/220: `MM` bit 6 can be written only once after reset; `SUPV` bit 7 governs restricted S/U access; `IARB[3:0]` reset nibble is `0xF`. The **entire SIMCR reset value remains unknown** in the catalog.

The profile tracks register widths, module membership, access policy, write policy, reset values when known, field masks, exact/qualified source page, and write-once fields. An unknown reset is represented by `null`, **not** zero. Generic register references without verified page/semantics remain explicitly marked unverified. Factory-test registers and unused address holes are not auto-imported.

## Safe integration

- Review/Apply still requires user approval and a Ghidra undoable transaction; the source-backed module ranges are not treated as proof of MCU identity.
- Ghidra 8-bit data uses `ByteDataType`; 16-bit and 32-bit use their matching widths. Existing symbols/data are preserved.
- PDF-derived geometry candidates introduced in PR #19 remain **read-only RAG evidence**. They do not override the audited MC68332 profile.
- No extra hardware models are mapped by falling back to MC68332; additional devices need their own manuals and distinct module/bitfield definitions.
- Private firmware is never committed to public CI.

Tests verify register containment, module aperture arithmetic, `RSR` byte addressing and write policy, `MM` write-once metadata, and unknown reset handling. Full GitHub Actions must pass before merge.

## 2026-12-10 — TPU geometry-only firmware references in Analyze/RAG

The already source-verified MC68332 TPU catalog is now exposed to Hardware
Analyze only as **geometry/reference evidence** after explicit MC68332
selection. The product view fail-closes unless the profile contains exactly
20 D-5 control registers and 100 D-6 conventional parameter words with the
reviewed offsets, 16-bit widths, D-30/PDF244 or D-37/PDF251 source folio,
D-5 access class for controls, UNKNOWN per-word parameter access, no bitfields,
no reset value and UNKNOWN write policy.

When the firmware Listing/XREF inventory references one of those 120 names,
Full Evidence reports the source PC, absolute candidate address, 16-bit width,
table access metadata, source folio and original instruction. It deliberately
does **not** interpret a source literal as a TPU register value or parameter
content and does not infer a channel function, service request, timing,
interrupt, execution or live TPU state. Generic CPU32 survey mode cannot
publish the MC68332 TPU geometry view.

Focused Hardware RAG recognizes TPU control names and canonical
`TPU_CHx_Py` parameter names only in TPU-focused queries, retaining the same
geometry-only caveat. The genuine Ghidra 12.1.4 fixture includes a TPUMCR
reference at the first D-5 control offset and a `TPU_CH15_P7` reference at
the final conventional D-6 word, checking both endpoints without assigning
field semantics.

This runtime view does not authenticate local PDF bytes. The independent
`HardwareTpuTableWitness` and SHA-pinned publisher-PDF CI remain the source
authentication boundary for all 120 D-5/D-6 rows.

## 2026-12-10 — QSM geometry-only firmware references in Analyze/RAG

The already source-verified MC68332 QSM catalog from Appendix D, Table D-4 is
now exposed to Hardware Analyze only as **geometry/reference evidence** after
explicit MC68332 selection. The fail-closed view requires exactly 64 canonical
QSM rows: sixteen control/SCI/QSPI registers plus sixteen 16-bit receive queue
words, sixteen 16-bit transmit queue words and sixteen 8-bit command queue
bytes. Every row must match the reviewed offset, width, access class and
D-18/PDF232 source folio, retain no bitfields or reset value, and keep UNKNOWN
write policy.

When the firmware Listing/XREF inventory references one of those names, Full
Evidence reports source PC, absolute candidate address, width, table access
metadata, source folio and original instruction. It deliberately does **not**
interpret source literals as QSM register values or queue contents and does not
infer SCI/QSPI enablement, baud rate, transfer completion, interrupt activity,
queue execution, instruction execution or live QSM state. Generic CPU32 survey
mode publishes no MC68332 QSM geometry view.

Focused Hardware RAG recognizes the control, SCI and QSPI names together with
canonical `RR0..RR15`, `TR0..TR15` and `CR0..CR15` queue names. The
genuine Ghidra 12.1.4 fixture covers representative endpoints and widths:
`QSMCR` at the table start, 16-bit `SPCR0`, and the final 8-bit `CR15`
queue byte. Each focused query must retain only its matching geometry source and
the static-only caveat.

This runtime view does not authenticate local PDF bytes. The independent
`HardwarePeripheralTableWitness` and SHA-pinned publisher-PDF CI remain the
source-authentication boundary for the complete D-4 QSM table.

## 2026-12-10 — TPURAM control-block geometry in Analyze/RAG

The already source-backed MC68332 TPURAM control block is now exposed as
geometry-only evidence for exactly three 16-bit supervisor registers:
`TRAMMCR`, `TRAMTST` and `TRAMBAR` at Table D-3 offsets `0x0B00`,
`0x0B02` and `0x0B04` (printed D-16 / physical PDF page 230).

`HardwareTpuRamGeometryEvidence` fails closed unless all three profile rows
match module, offset, width, access, source page, empty bitfield list, unknown
reset value and unknown write policy. Generic CPU32 returns an empty view.

Hardware Analyze can retain firmware Listing/XREF references to these rows and
focused RAG can select a requested control register, but the output remains
**GEOMETRY ONLY**. Literal writes do not establish active TPURAM base, test
mode, RAM contents, execution or live TPURAM state. This does not reinterpret
`TRAMBAR` as an active mapping and does not model the 2 KiB TPURAM contents.

The real Ghidra 12.1.4 fixture contains isolated direct `MOVE.W` writes to all
three control-register addresses and verifies a complete 3/3 geometry section
plus focused `TRAMTST` RAG isolation.

The Full Evidence summary keeps these categories disjoint: `TRAMBAR` remains an
initialization-register reference, while `TRAMMCR`/`TRAMTST` are counted as two
additional TPURAM geometry-only references. All three are excluded from the
catch-all `Other MCU register references` count.

## 2026-12-10 — geometry-only evidence isolation from startup/configuration

TPU, QSM and TPURAM geometry/reference rows remain visible in Full Evidence and
focused Hardware RAG, but they no longer feed the unified startup/configuration
evidence stream or automatic function-role proposals. This preserves the
existing geometry-only contract: a source write to one of these rows is still a
Listing/XREF observation, not a decoded peripheral state or evidence that the
owning function configures that peripheral.

The filter is shared by the Listing and CFG/P-code startup inputs and by
function-role observation generation. It covers all TPU D-5/D-6 rows, all QSM
D-4 rows, and TPURAM `TRAMMCR`/`TRAMTST`. `TRAMBAR` is deliberately
excluded from this geometry-only filter because it remains a separately
modeled initialization-register reference; its presence still does not prove an
active TPURAM mapping.

Register naming Review/Apply remains unchanged and continues to require the
existing user approval/undoable transaction path. The change only prevents
geometry-only observations from being promoted into stronger startup-state or
function-role interpretations.

The real Ghidra 12.1.4 fixture verifies that representative TPU, QSM and
TPURAM geometry references remain in `scan.sites` and their focused RAG
sections, are absent from `startupEvidence` and geometry-only function-role
proposals, while `TRAMBAR` remains present in startup evidence.

### Function-role defense for geometry-only rows

The public function-naming proposal layer now independently refuses to assign
a `CONFIGURE_TPURAM_TPU` semantic role from `TRAMBAR` together with
geometry-only `TPUMCR/TRAMMCR/TRAMTST` observations. This duplicates the
caller-side isolation added in the Analyze pipeline on purpose: a future or
test caller cannot bypass that filter and recreate a review-ready function
claim from table geometry alone.

Such observations may still be retained as source references and may appear in
register-name Review/RAG, but the function proposal remains
`UNCLASSIFIED/EVIDENCE_TOO_WEAK`. The confidence threshold is now role-specific rather than a count of arbitrary
distinct register names. Geometry-only `TPUMCR` and unrelated SIM port writes
such as `PORTF0` therefore cannot pad a SIM-clock role:
`SIMCR+SYNCR+TPUMCR` and `SIMCR+SYNCR+PORTF0` remain weak, while
`SIMCR+SYNCR+SYPCR` can still form the existing review-only SIM-clock
candidate. Chip-select confidence likewise counts only CSPAR/CSBAR/CSOR
evidence. No runtime TPU/TPURAM state or function purpose is inferred.

### Overview/Full Evidence geometry partition

The three-part Hardware Analyze Overview and Full Evidence now share one
canonical geometry-only register classifier. With an explicitly selected
MC68332 profile, TPURAM (excluding the separately modeled TRAMBAR
initialization row), TPU and QSM source references are counted in dedicated
geometry-only categories instead of also inflating the catch-all
`Other/omitted register references` count.

Generic CPU32 survey mode deliberately does not inherit that MC68332
interpretation. The same address/name hypotheses remain ordinary unverified
`Other` references unless a concrete MC68332 profile is selected. This keeps
the Overview and Full Evidence numerically consistent without converting
address matches into device identification or active peripheral state.

The shared classifier is also used by the existing startup/configuration and
function-role isolation paths. Canonical TPU/QSM register-name lookups are
cached so Overview classification stays bounded for the 200,000-row evidence
ceiling rather than rebuilding the 120-row TPU or 64-row QSM name catalogs per
source site.

### CSPAR0/1 raw source evidence

The focused MC68332 Analyze view now exposes exact Listing/XREF source rows for
`CSPAR0` and `CSPAR1` when the MC68332 profile is explicitly selected.
These rows are **raw shared 16-bit source words only**. They are intentionally
kept separate from sourced bitfield decoding because the current contract does
not claim per-pin runtime assignment from a firmware literal.

CSPAR still participates in the existing function-local conditional chip-select
snapshot together with CSBAR/CSOR. The new rows improve provenance: an operator
can see the exact source PC, address, literal and instruction that contributed
the shared CSPAR word instead of seeing only its downstream appearance in the
12-row conditional CS table.

No CSPAR row establishes instruction execution, active pin function, physical
chip-select assertion, bus wiring, one simultaneous CS configuration or a
device readback. CSPAR words are never combined across functions, MM windows or
branch alternatives. In generic CPU32 survey mode they remain ordinary
unverified `Other` address/name hypotheses rather than MC68332 pin-assignment
evidence.

The synthetic Ghidra 12.1.4 fixture contains isolated full-word writes
`CSPAR0=0x2F7F` and `CSPAR1=0x00AA` in separate functions. The regression
requires both raw rows, a separate Overview count, focused RAG isolation and
the explicit no-physical-assertion caveat without changing the existing
independent CSBAR0-only conditional snapshot.

