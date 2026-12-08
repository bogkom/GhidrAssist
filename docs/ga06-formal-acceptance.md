# GA-06 formal acceptance — sourced extendible profiles and conflict matching

This file is both the acceptance matrix and an exact-head workflow trigger.
GA-06 may be marked DONE only after every workflow listed below is SUCCESS on
the same pull-request HEAD and review is clean.

## Roadmap criterion

GA-06 acceptance text is:

> Explicit model/version/page/bitfields/reset source; SVD/RDL feasibility

The criterion does **not** require unsafe automatic import of arbitrary
third-party register files. It requires the profile mechanism to make source
identity and uncertainty explicit and to determine whether common exchange
formats can be represented without dropping the provenance required by
GhidrAssist.

## Accepted invariants

1. **Explicit device/model source.** Generic CPU32 has no peripheral catalog.
   MC68332 is an explicitly selected concrete device backed by MC68332UM
   Motorola 1995 metadata; unknown device names are refused.
2. **Register/module/page/bitfield source.** Profile/source audits and the
   SHA-pinned publisher workflow verify the current reviewed MC68332 register
   geometry, page claims and reviewed field evidence. Unsupported fields
   remain UNKNOWN.
3. **Reset source is explicit and fail-closed.** Built-in reset values exist
   only where reviewed source established them; unknown/conditional reset is
   null, never fabricated zero. External preview schema v2 adds a bounded
   RESET value+mask+source-page claim, while v1 stays compatible and cannot
   silently acquire reset semantics.
4. **Conflict matching remains read-only.** Two external manifests compare
   modules, registers, fields, reset claims, page labels, document claims and
   possible cross-name address aliases without importing either profile.
5. **SVD/RDL feasibility is resolved, not hand-waved.** CMSIS-SVD 1.3 and
   SystemRDL 2.0 can represent the structural register/field/reset layer, but
   neither raw format is automatically promoted to verified manufacturer-PDF
   provenance. The feasibility contract therefore requires an explicit
   provenance adapter/sidecar before any future verified import.
6. **No automatic Apply/import authority.** Preview, comparison, local PDF
   checksum and exchange feasibility are read-only. The existing active
   profile and Ghidra Program remain unchanged.

## Required exact-head workflows

- Hardware profile sanity tests
- Hardware profile manifest preview tests
- Hardware profile source coverage audit
- Hardware local PDF identity checksum tests
- GA-10/16 official MC68332UM PDF source and folio verification
- Hardware Analysis extension integration build

The official PDF workflow authenticates the currently reviewed publisher bytes
before extracting evidence. The local-PDF checksum workflow only compares
caller-selected local bytes with an explicit claimed SHA and does not infer
edition/page identity by itself.

## SVD/RDL reference boundary

Reviewed standards used for the feasibility statement:

- Arm CMSIS-SVD device/register schema:
  https://arm-software.github.io/CMSIS_5/SVD/html/elem_device.html
  and https://arm-software.github.io/CMSIS_5/SVD/html/elem_registers.html
- Accellera SystemRDL 2.0:
  https://www.accellera.org/downloads/standards/systemrdl

The product does not fetch these standards at runtime and does not parse raw
SVD/SystemRDL in this acceptance package.

## Non-claims

GA-06 acceptance is not MCU auto-detection, physical bus verification, actual
reset observation, runtime MM/VBR/ISR state, arbitrary SVD/SystemRDL import,
manufacturer authentication of caller-supplied manifests, or Apply authority.
No private ECU411 firmware, production Ghidra Program, user profile,
Wyse/Precision host or Supervisor worker is used.
