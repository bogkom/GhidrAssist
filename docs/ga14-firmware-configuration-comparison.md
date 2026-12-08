# GA-14 — read-only firmware configuration comparison

Status: first implementation tranche for Ghidra 12.1.4 PUBLIC.

## Version Tracking assessment

Ghidra Version Tracking is useful for **code/data correspondence** between a
source and destination Program, but it is not the authority for hardware
configuration evidence in GhidrAssist.

The Ghidra 12.1.4 source for
`AutoVersionTrackingTask` documents exact and reference correlators and then
accepts selected matches and applies markup from the source Program to the
destination Program. Source:
https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.1.4_build/Ghidra/Features/VersionTracking/src/main/java/ghidra/feature/vt/gui/actions/AutoVersionTrackingTask.java

Therefore GA-14 does **not** invoke Auto Version Tracking automatically and does
not interpret a VT association as proof that an MMIO write, RESET path, VBR or
chip-select state executes. VT can later be offered as an optional investigator
aid for function correspondence; GA-14 configuration claims remain derived
from each Program's independently analyzed, source-bound hardware evidence.

## Implemented comparison contract

The first tranche compares two explicitly selected **MC68332** Analyze results.
The operator workflow is:

1. Open firmware A in CodeBrowser, select the explicit MC68332 profile and run
   Hardware Analyze.
2. Choose **Set diff baseline**. GhidrAssist detaches immutable comparison
   evidence; it keeps no Program object and gains no write authority.
3. Open firmware B, again select MC68332 and run Analyze.
4. Choose **Compare firmware...** to view the read-only source-evidence delta.

The comparison requires canonical 64-hex-character Ghidra executable SHA-256
metadata on each side and the same Ghidra language. The SHA is recorded as
**original import metadata**; it is not represented as a digest of later edits
to the Ghidra Program database. Program modification numbers are retained
separately.

### Register / peripheral evidence

The comparison consumes the already deduplicated
`HardwareStartupEvidenceMerge` Listing + CFG/P-code rows. It never parses
Markdown or CSV back into trusted evidence.

The semantic comparison key is MCU register name + candidate MMIO address.
Function and instruction addresses are retained as provenance but are not used
to align firmware versions, because code may relocate.

An `EXACT_CANDIDATE_CHANGE` is possible only when both bounded register
inventories are complete and each side has one non-uncertain literal candidate.
Unknown widths/values, conflicting literals, conditional source evidence,
unknown pointer aliases, truncated CFG inventories or omitted rows prevent an
exact claim.

Chip-select rows are classified separately, but this tranche compares only
**source candidate CS register words**. It does not combine unrelated
CSBAR/CSOR/CSPAR writes into an active bus map and does not infer external
wiring.

### VBR evidence

MOVEC-to-VBR source candidates are taken from the revision-bound joint source
inventory. A changed VBR base is exact only when both inventories are complete
and each side has one non-uncertain candidate base. Missing, omitted, uncertain
or conflicting candidates remain ambiguous/unknown.

### Bounded output

Input and display sizes are bounded. The report retains total counts and an
explicit omitted-delta count when the display cap is reached. Absence from the
display is never interpreted as equality.

## Safety boundary

This is static comparison of independently analyzed source evidence. It does
not prove:

- instruction execution or feasible runtime branch selection;
- the first successful SIMCR write or latched MM state;
- active VBR/ISR state;
- physical chip-select windows or attached devices;
- that identical original executable SHA metadata means identical edited
  Ghidra project state;
- any Review/Apply permission.

GA-14 adds no database write path. Existing Review/Apply/Undo authorization is
unchanged.

## Remaining GA-14 work

This tranche establishes the evidence schema, Version Tracking decision and
usable baseline/current UI. Formal GA-14 acceptance still requires isolated
two-Program Ghidra regression on exact SHA and source-scoped CS-window delta
coverage without combining function/branch contexts. Until those gates are
present and green, GA-14 remains PARTIAL.
