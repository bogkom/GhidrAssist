# GhidrAssist — końcowy raport GA-01–GA-18

Data odbioru: **2026-12-08**  
Target: **Ghidra 12.1.4 PUBLIC**  
Stan roadmapy przy rozpoczęciu tego raportu: **18/18 obszarów DONE, 0 PARTIAL/DEFERRED**.

## Wynik

Zakres GA-01–GA-18 spełnia jawne kryteria odbioru zapisane w
`docs/hardware-18-track-roadmap.md`. Odbiór jest oparty na dokładnych
pull-request HEAD-ach, deterministycznych regresjach, pełnych buildach
rozszerzenia i rzeczywistych izolowanych testach syntetycznej Ghidry tam,
gdzie wymagało tego kryterium.

Nie jest to stwierdzenie, że statyczna analiza dowodzi rzeczywistego
wykonania ECU411 albo fizycznego stanu MCU.

## Macierz odbioru

| Obszar | Formalny pakiet / główny dowód | Exact acceptance HEAD | Wynik |
|---|---|---|---|
| GA-01 | PR #463 — RESET vector/entry + bounded static flow | `8bfbcd1547ac58ceee214b7bdd50fcf9a28c9b3b` | 5/5 workflow SUCCESS |
| GA-02 / GA-03 | PR #464 — path-conditional + indirect MMIO | `a0d2828a2facf00f3adca35e24a5d62077be6f8d` | 11/11 workflow SUCCESS |
| GA-04 | PR #458 — 12-row conditional chip-select table | `d9253d64c9e9667a59bead845da16bdf34e7b836` | 3/3 workflow SUCCESS |
| GA-05 | PR #453 — safe CPU32/model-specific Review/Apply | `cdbaeba2ac700ddceef567758047ed42fe59b923` | 6/6 workflow SUCCESS |
| GA-06 | PR #461 — sourced MCU profiles + SVD/RDL feasibility | `8ab14695118fddddf2744a17d17675fb3174da0a` | 29/29 workflow SUCCESS |
| GA-07 / GA-09 | PR #388 + accepted supporting PRs #374/#376/#383/#385/#387 | formal matrix recorded 2026-11-27 | DONE |
| GA-08 / GA-13 | PR #465 — safe naming + durable provenance | `e87bea52140af88c1dcdde6beddc5d972127eef6` | 10/10 workflow SUCCESS |
| GA-10 / GA-16 | PR #457 — sourced bitfields + PDF/RAG provenance | `912ba2596327d98340d83088a330d16d8a5a0fea` | 7/7 workflow SUCCESS |
| GA-11 | PR #462 — vector/VBR/ISR static candidates | `3f7fd7876cc3319f36b7be63bd03db3a674353c6` | 9/9 workflow SUCCESS |
| GA-12 | PR #459 — resumable/version-aware analysis | `d8625ab0951bc2f9514ff7052ed5d0c3a1f28564` | required gates SUCCESS |
| GA-14 | PR #471 + PR #472 — source-safe two-firmware comparison | `1f967d129839d02660ef2bcf88537d9cb8c44068` | 71/71 workflow SUCCESS |
| GA-15 | PR #467 — bounded Agentic evidence + policy | `cd2bb9b1f4d09a7330413714e3c4216bcde07bfe` | 7/7 workflow SUCCESS |
| GA-17 | PR #460 — isolated Ghidra CI + rollback | `d983e366d1d6eab62e6ebfa229ec275ee9ad1aae` | 3/3 workflow SUCCESS |
| GA-18 | PR #469 — Automation API v3 exact-head acceptance | `433298b80c7ef083a69004710ba94048ed3a3df8` | 7/7 workflow SUCCESS |

Pełne run ID, warunki negatywne, ograniczenia i squash SHA pozostają zapisane
w formalnych sekcjach odbiorowych roadmapy. Historycznych wyników nie
nadpisano i nie przenoszono PASS pomiędzy różnymi SHA.

## Co zostało faktycznie dostarczone

### Analiza MCU

- RESET vector/entry, bounded static CALL/CFG reachability i jawne stany
  reachable/candidate/unknown.
- Path-conditional SIMCR/MM, TRAMBAR, CSBAR/CSOR/CSPAR i VBR evidence z
  zachowaniem uncertainty, call barriers, aliases i write-width semantics.
- Indirect MMIO przez A/D registers, indexed modes i P-code bez wymyślania
  stałych po utracie dowodu.
- 12-wierszowa, model-scoped tabela CSBOOT/CS0..CS10.
- Statyczne exception/VBR/ISR candidates bez promowania ich do aktywnych IRQ.
- Dwu-firmware, read-only GA-14 diff dla source-bound SIM/peripheral/VBR oraz
  source-scoped chip-select contexts bez mieszania funkcji, gałęzi i MM0/MM1.

### Dokumentacja sprzętowa

- Jawny wybór profilu MC68332.
- Model/manual/page/edition provenance.
- Fail-closed bitfield decode: niezweryfikowane pola pozostają UNKNOWN.
- Fizyczna strona PDF, printed folio i SHA-pinned publisher evidence dla
  krytycznych źródeł.
- RAG nie promuje niejednoznacznych wierszy PDF do zweryfikowanych faktów.

### Bezpieczna edycja i trwałość

- Review/Apply/Undo/Redo z transakcjami i native Ghidra Undo.
- Brak dziedziczenia modelowych map przez generic CPU32.
- Collision/stale/revision/storage/type guards dla nazw funkcji i pointer
  variables.
- Durable, bounded receipts dla zmian i rationale.
- Program/source fingerprint, invalidation, completed/partial checkpoint
  resume oraz fresh-JVM regressions.

### Agentic i automatyzacja

- Bounded findings/tool context i jawne loss receipts.
- Revision-pinned pagination/history/checkpoints.
- Exact-run cancellation, Program-switch invalidation i late-callback refusal.
- ReAct korzysta z istniejących natywnych narzędzi zamiast duplikować ich
  semantykę.
- Automation API v3: canonical bounded receipts, local Bearer transport,
  Program/revision/source SHA guards i run-local quota/policy.
- Produkcyjne write przez Automation pozostaje wyłączone; zaakceptowany write
  path dotyczy tylko jawnie opt-in, izolowanego review-copy AUTO_SAFE.

## Rodzaje dowodu

W końcowym odbiorze rozróżniane są:

- **source/unit regression PASS**;
- **GitHub Actions CI PASS** na dokładnym SHA;
- **real isolated synthetic Ghidra 12.1.4 PASS**;
- **real CodeBrowser/Xvfb PASS**, gdy kryterium tego wymagało;
- **manual GUI PASS / Supervisor PASS** — tylko tam, gdzie istnieje odrębny
  historyczny dowód; nie są automatycznie przypisywane do końcowego odbioru.

Historyczne lokalne Wyse/Precision oraz workery/timery Supervisora pozostały
zatrzymane. Finalny tor rozwoju i odbioru był CI-first:
**kod → deterministyczna regresja → GitHub Actions → review → integracja**.

## Niezmienne ograniczenia bezpieczeństwa

Odbiór GA-01–GA-18 **nie oznacza**:

- że instrukcja została wykonana tylko dlatego, że istnieje w Listing/CFG;
- że CFG reachability jest rzeczywistym przebiegiem;
- że zapis SIMCR oznacza aktywny lub zatrzaśnięty MM;
- że MOVEC-to-VBR oznacza aktywną relokację przerwań;
- że vector pointer oznacza aktywny ISR/IRQ;
- że CSBAR/CSOR/CSPAR decode jest fizyczną mapą magistrali;
- że import SHA jest digestem później edytowanego Program DB;
- że SourceType identyfikuje człowieka albo model AI;
- że Ghidra Version Tracking association jest dowodem konfiguracji sprzętu;
- że zielony test syntetyczny dowodzi wykonania prywatnego firmware ECU411.

Oryginalny firmware ECU411, produkcyjny projekt Ghidry, profile użytkownika,
OAuth/secrets i prywatne dane nie były wymagane do publicznego CI.

## Stan końcowy

Na dzień 2026-12-08 wszystkie **GA-01–GA-18 są formalnie DONE** według
jawnych kryteriów roadmapy.

Dalsze prace mogą rozwijać możliwości produktu — np. kolejne MCU, większy
korpus zweryfikowanych bitfieldów, dodatkowe heurystyki porównawcze lub nowe
scenariusze GUI — ale nie są już zaległymi kryteriami odbioru GA-01–GA-18.

Nadrzędnym, szczegółowym rejestrem dowodów pozostaje
`docs/hardware-18-track-roadmap.md`.
