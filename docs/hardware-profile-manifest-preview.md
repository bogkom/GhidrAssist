# GA-06 — External profile manifest preview (versions 1 and 2)

This is a **preview-only** input format. It never registers a new device,
edits a Ghidra Program, creates MCU registers, renames symbols, or adds data
to RAG. The official MCU model, PDF bytes, edition, checksum and page labels
are **NOT verified** merely because they appear in a manifest. Use an
isolated project for the eventual verified import/apply workflow.

In **Hardware Analysis**, click **Preview profile...** and select a local
UTF-8 TSV file (maximum 1 MiB). The parser is strict and rejects duplicate
registers, overlapping register/module apertures, out-of-range masks, bad
width/alignment and unknown references *before* displaying a preview.
Unsupported record kinds and schema versions are rejected. No network
requests are made from this feature.

Format (tabs between fields):

```text
GHIDRASSIST_PROFILE	2
DOCUMENT	MC68332	MC68332UM	https://www.nxp.com/docs/en/user-guide/MC68332UM.pdf	Motorola-1995	UNKNOWN
MODULE	SIM	0x0A00	0x0080	D-1 PDF page 215
REGISTER	SIM	SIMCR	0x0A00	16	D-4 PDF page 218
FIELD	SIMCR	MM	0x0040	D-5 PDF page 219
FIELD	SIMCR	IARB	0x000F	D-6 PDF page 220
RESET	SIMCR	0x000F	0x000F	D-6 PDF page 220
```

The `DOCUMENT` line provides a **claimed** device ID, manual ID, HTTPS
URL, edition (`UNKNOWN` allowed) and PDF SHA-256 (`UNKNOWN` or 64
hex characters). MODULE and REGISTER offsets are relative to the 4 KiB
internal address aperture, not automatically absolute memory addresses.
The sample intentionally does not encode MM-specific absolute addresses or
claim active hardware state. REGISTER width must be 8, 16 or 32. FIELD
masks must be nonzero, within the width and non-overlapping.

The preview counts ambiguous physical-page references but does not access
the linked manual or verify its content. The current built-in MC68332
profile and safe Review/Apply policy remain unchanged. Full edition-aware
verified SVD/RDL import with manual provenance and user-approved changes
is still not implemented.

CI must pass both the strict parser tests and full Ghidra 12.1.4 extension
build. GUI preview on an isolated Ghidra project COPY remains a separate
user-approved Supervisor acceptance test. Do not merge on CI alone.

## 2026-11-03 — fail-closed numeric PDF page claims

GA-06 profile preview shares the `ManualPdfPageClaim` validator with
GA-10 field decoding. Invalid/reversed/out-of-bounds page ranges and
ambiguous or duplicate claims increase the preview's `ambiguousPages`
count rather than being promoted to a numbered citation. Structural
validation remains preview-only and cannot register MCU profiles or
mutate Ghidra. Numeric page syntax still is **unverified metadata**:
it proves neither the document edition nor any register meaning.

## 2026-11-05 — untrusted source URL hygiene (GA-06)

The claimed `DOCUMENT` source must be a syntactically valid **HTTPS URI**
with a recognized host, no embedded userinfo/credentials and no invisible,
non-ASCII or non-printable characters. Printable percent-encoded paths and
query strings remain accepted; none are decoded, resolved or fetched by the
preview. Unexpected carriage returns **inside** TSV records are rejected;
standard CRLF line endings remain supported. This prevents misleading host
labels in UI reports and silent record splicing, not validation of a PDF
edition, checksum or page contents. No profile is imported into Ghidra.

## 2026-11-10 — fail-closed public Preview/Comparison source boundary (GA-06)

`HardwareProfileManifestPreview.parse` already checked the untrusted
tab-delimited manifest, but its public `Source`, `Module`, `Register`,
`Field` and `Preview` Java records could be constructed directly
without parsing. The read-only two-profile comparator previously accepted
that forged `Preview` as a validated external inventory. A new *shared*
public-record structural gate now checks:

- document identifier, exact printable HTTPS URL without userinfo, bounded
  edition and claimed digest (still NOT authenticated);
- bounded 4 KiB module apertures, non-overlapping case-insensitive
  module and register namespaces, natural 8/16/32-bit register alignment,
  exact canonical module owner and collision-free register extents;
- case-insensitive field identity, mask width and overlap per register,
  explicit existing owner and bounded source label;
- total 1024-row budget, no null rows and a **recomputed** count of missing
  or ambiguous PDF page claims. Direct constructor callers can no longer
  invent a smaller uncertainty count or "VALIDATED STRUCTURE" from
  contradictory records.

`HardwareProfileManifestComparison.Report` now independently checks
bounded metadata, all five discrepancy-count categories, exact
retained+omitted findings accounting and duplicate/contradictory findings.
A report still contains **claims** about two supplied manifest inventories,
not verified hardware differences, PDF bytes or a trusted silicon profile.

Java 21 tests exercise the parser **and direct public construction**,
reordered/duplicate modules, overlapping registers, register/field ownership,
mask width and missing source pages, plus forged comparison totals, duplicate
details and output injection. Full Ghidra 12.1.4 PUBLIC / Java 25 extension
build and applicable isolated CI remain exact-SHA gates. These changes
are read-only: **no external profile is imported**, no active MCU inferred,
and no symbols/blocks/firmware/OAuth/production Ghidra project are modified.
GA-06 remains PARTIAL.

## 2026-12-01 — independent source DOCUMENT differences in profile comparisons

The two-manifest comparison now carries a separate **document provenance
claim difference** ledger. Even when all MODULE, REGISTER, FIELD and
PDF-page-label definitions compare equal, a different claimed manual ID,
source HTTPS URL, edition or PDF SHA-256 is listed and counted as a
discrepancy. Differences use stable `DOCUMENT:MANUAL_ID`,
`DOCUMENT:URL`, `DOCUMENT:EDITION` and `DOCUMENT:SHA256` keys;
claimed digest hexadecimal casing does not introduce a false mismatch.
A missing/UNKNOWN digest is never treated as equal to a claimed digest.
Discrepancies count toward the existing bounded finding/omission summary.
Existing source-only Report callers retain the legacy constructor with
explicit zero new-document discrepancies.

This change does **not** download or authenticate any linked PDF, infer that
two editions are equivalent, verify MCU identity or authorize importing
external peripheral registers. Java21 comparison regression checks identical
structural inventories with divergent source claims, four independent source
claim changes, missing versus claimed checksum, canonical digest case,
public-report count tampering and malformed/hidden markup controls.
Ghidra 12.1.4 PUBLIC Java25 compilation and applicable isolated CI are
separate acceptance gates. GA-06 remains PARTIAL.

## 2026-12-01 — canonical independent register alias comparison (GA-06)

When comparing two unverified external MCU profiles, the source manifest's
REGISTER row order is not hardware evidence or a ranking of possible bus
aliases. The read-only cross-name overlap scan now visits both manifest
register inventories in canonical, case-independent register-identity order
before emitting possible address-overlap pairs. Two manifests containing the
same structural rows but with different TSV row order therefore produce the
same overlap count, retained finding order and human-readable comparison.
The existing 100-finding display cap still discloses how many discrepancies
are omitted; input row order cannot decide which alias witnesses are shown.

Deterministic Java21 regressions exercise independently reordered left/right
register inventories, multiple overlapping 8/16/32-bit entries and unchanged
read-only/UNKNOWN status. A register overlap is a **possible static alias
claim**, not observed bus mapping, physically active CS hardware, verified
MC68332 identity, PDF authenticity or authorization to change Ghidra.
Complete Java25 Ghidra 12.1.4 PUBLIC extension and applicable isolated CI
must pass on the exact candidate SHA before integration. **GA-06 remains
PARTIAL**; no external profile import is performed.


## 2026-12-08 — schema v2 reset source and SVD/SystemRDL feasibility

Schema **version 1 remains accepted unchanged**. Version 2 adds exactly one
new preview-only row:

`RESET <register> <value> <mask> <source-page>`

The row is a **claim**, not an observed power-on state. The register must
already exist, value and mask must fit its declared 8/16/32-bit width, mask
must be nonzero, value cannot set undefined-mask bits, and only one RESET row
is accepted per register. Missing RESET rows mean **UNKNOWN**, never zero.
RESET page labels participate in the same ambiguity accounting and the
two-manifest comparator independently reports reset value/mask and reset-page
differences. Version 1 cannot silently accept RESET rows.

### Exchange-format feasibility

GhidrAssist now exposes an explicit read-only feasibility contract instead of
the vague statement that SVD/RDL support might be added later:

- **CMSIS-SVD 1.3** is structurally representable for device version,
  peripherals/registers/fields and resetValue/resetMask. Arm's schema
  documentation is the reviewed reference:
  https://arm-software.github.io/CMSIS_5/SVD/html/elem_device.html and
  https://arm-software.github.io/CMSIS_5/SVD/html/elem_registers.html .
- **SystemRDL 2.0** is structurally representable for register/field hierarchy,
  byte addressing and reset properties. The reviewed public standard is
  https://www.accellera.org/downloads/standards/systemrdl .

Neither standard is treated as a standardized manufacturer-manual citation
scheme for GhidrAssist. Raw exchange data therefore remains
`VERIFIED_IMPORT=false`. A future verified adapter must provide explicit
device model/version where the format does not standardize it, manual ID and
edition, publisher PDF SHA-256, physical/printed page mapping, and
register/field/reset source pages. Until that separate provenance is verified,
SVD/SystemRDL can only feed a structural preview/translation stage and **must
not register a device profile or obtain Review/Apply authority**.
