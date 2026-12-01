package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * GA-11: bounded planning of read-only *source image* exception-table
 * candidates named by a MOVEC-to-VBR instruction. Static CFG reachability
 * and a possible register value are never evidence of active runtime VBR,
 * ISR execution or relocation having occurred.
 */
public final class HardwareVbrRelocationEvidence {
    private HardwareVbrRelocationEvidence() {}
    public static final int MAX_SOURCE_SITES=256;
    public static final int MAX_TABLES=3;
    public static final int MAX_REPORTED_SITES=32;
    // Independent source-inventory bound: this Java21 planner does not
    // require Ghidra or the unrelated CALL solver at compile time.
    public static final int MAX_RESET_SOURCE_ENTRIES=50_000;
    public static final long MAX_24BIT=0xffffffL;
    public static final long MAX_CPU32=0xffffffffL;
    private static final long TABLE_BYTES=1024L; // MC68332UM CPU32 VBR, 256 x 4

    public enum Relation {
        IN_OBSERVED_RESET_CALL_SUBSET,
        OUTSIDE_OBSERVED_RESET_CALL_SUBSET,
        RESET_ROOT_UNKNOWN
    }
    public enum TableState {
        TABLE_BYTES_CANDIDATE,
        UNKNOWN_SOURCE_REGISTER,
        UNALIGNED_SOURCE,
        OUTSIDE_SELECTED_MCU24_RANGE,
        CROSSES_24BIT_LIMIT
    }
    /** One decoded MOVEC-to-VBR site; value is a local joined CFG hypothesis. */
    public record Site(long functionEntry,long instruction,Long sourceValue,
                       boolean incompleteCfg,boolean priorUnknownCall) {
        public Site {
            if(functionEntry<0 || functionEntry>MAX_24BIT ||
                    instruction<functionEntry || instruction>MAX_24BIT ||
                    (functionEntry&1)!=0 || (instruction&1)!=0 ||
                    // Preserve the original 32-bit MOVEC source word in
                    // source-level evidence. A word above MC68332's
                    // selected 24-bit range is INVALID for table scanning,
                    // not a reason to abort every other source-site row.
                    sourceValue!=null && (sourceValue<0 ||
                            sourceValue>MAX_CPU32))
                throw new IllegalArgumentException("Invalid VBR source coordinates");
        }
    }
    public record Row(long functionEntry,long instruction,Long sourceValue,
                      Relation resetRelation,TableState tableState,
                      boolean incompleteCfg,boolean priorUnknownCall,
                      boolean resetGraphIncomplete) {
        public Row {
            // Public records are also constructed outside the source planner.
            // Never allow an invented word/state pair to claim a table scan.
            new Site(functionEntry,instruction,sourceValue,incompleteCfg,priorUnknownCall);
            if(resetRelation==null || tableState==null ||
                    tableState!=HardwareVbrRelocationEvidence.tableState(sourceValue))
                throw new IllegalArgumentException(
                    "Contradictory MOVEC source site or table state");
        }
    }
    /** Plan only; table memory is read separately from the current Program. */
    public record Plan(int observedSourceSites,int unknownSourceValues,
                       int invalidSourceValues,int eligibleTableBases,
                       boolean tableScanTruncated,boolean siteDisplayTruncated,
                       List<Long> tableBases,List<Row> rows) {
        public Plan {
            // This public record is a source certificate. A caller must not
            // bypass plan() to publish impossible full-inventory counts, an
            // impossible scan limit or a reordered/duplicated MOVEC witness.
            if(observedSourceSites<0 || observedSourceSites>MAX_SOURCE_SITES ||
                    unknownSourceValues<0 || invalidSourceValues<0 ||
                    (long)unknownSourceValues+invalidSourceValues>observedSourceSites ||
                    eligibleTableBases<0 ||
                    eligibleTableBases>observedSourceSites-
                        unknownSourceValues-invalidSourceValues ||
                    tableBases==null || tableBases.size()>MAX_TABLES ||
                    tableBases.size()>eligibleTableBases ||
                    rows==null || rows.size()>MAX_REPORTED_SITES ||
                    rows.size()>observedSourceSites ||
                    siteDisplayTruncated!=(rows.size()<observedSourceSites) ||
                    tableScanTruncated!=(tableBases.size()<eligibleTableBases))
                throw new IllegalArgumentException(
                    "Contradictory or unbounded VBR source plan");
            Set<Long> selectedBases=new HashSet<>();
            for(Long base:tableBases)
                if(base==null || !selectedBases.add(base) ||
                        HardwareVbrRelocationEvidence.tableState(base)!=
                            TableState.TABLE_BYTES_CANDIDATE)
                    throw new IllegalArgumentException(
                        "Invalid/duplicate source table base");
            int shownUnknown=0,shownInvalid=0;
            long previousPc=-1L;
            Set<Long> displayedBases=new HashSet<>();
            Map<Long,Integer> displayedPriorities=new HashMap<>();
            for(Row row:rows) {
                if(row==null || row.instruction()<=previousPc)
                    throw new IllegalArgumentException(
                        "Null, duplicate or reordered MOVEC source row");
                previousPc=row.instruction();
                // Recheck the visible source units and candidate priority
                // instead of trusting arbitrary public record constructors.
                new Row(row.functionEntry(),row.instruction(),row.sourceValue(),
                    row.resetRelation(),row.tableState(),row.incompleteCfg(),
                    row.priorUnknownCall(),row.resetGraphIncomplete());
                switch(row.tableState()) {
                    case UNKNOWN_SOURCE_REGISTER -> shownUnknown++;
                    case TABLE_BYTES_CANDIDATE -> {
                        displayedBases.add(row.sourceValue());
                        int priority=(row.resetRelation()==
                            Relation.IN_OBSERVED_RESET_CALL_SUBSET?0:2)+
                            (row.incompleteCfg() || row.priorUnknownCall()?1:0);
                        displayedPriorities.merge(row.sourceValue(),priority,Math::min);
                    }
                    default -> shownInvalid++;
                }
            }
            int hidden=observedSourceSites-rows.size();
            if(unknownSourceValues<shownUnknown ||
                    unknownSourceValues>shownUnknown+hidden ||
                    invalidSourceValues<shownInvalid ||
                    invalidSourceValues>shownInvalid+hidden ||
                    eligibleTableBases<displayedBases.size())
                throw new IllegalArgumentException(
                    "VBR counters contradict displayed source rows");
            if(hidden==0) {
                if(unknownSourceValues!=shownUnknown ||
                        invalidSourceValues!=shownInvalid ||
                        eligibleTableBases!=displayedBases.size())
                    throw new IllegalArgumentException(
                        "Complete VBR source inventory must reconcile exactly");
                List<Long> ranked=new ArrayList<>(displayedBases);
                ranked.sort(Comparator.comparingInt(
                    (Long candidate)->displayedPriorities.get(candidate))
                    .thenComparingLong(Long::longValue));
                if(!tableBases.equals(ranked.subList(0,tableBases.size())))
                    throw new IllegalArgumentException(
                        "Table scan selection contradicts source-only priority");
            }
            tableBases=List.copyOf(tableBases);
            rows=List.copyOf(rows);
        }
        public String markdown(){
            StringBuilder out=new StringBuilder();
            out.append("## Relocated VBR source-table candidates (GA-11)\n\n")
               .append("- Provenance: decoded MOVEC-to-VBR sites and bounded ")
               .append("intraprocedural joined source registers; **runtime VBR UNKNOWN**. ")
               .append("RESET direct-call subset is source reachability, not execution.\n")
               .append("- MOVEC source sites sampled: ").append(observedSourceSites)
               .append("; unknown source registers: ").append(unknownSourceValues)
               .append("; unaligned / out-of-range sources: ")
               .append(invalidSourceValues)
               .append(" (out-of-MCU24 source words never masked to an alias)")
               .append("; distinct eligible table bases: ")
               .append(eligibleTableBases).append("; inspected bases: ")
               .append(tableBases.size()).append(".\n")
               .append("- Bounded table scan priority is a deterministic ")
               .append("SOURCE-ONLY budget heuristic: observed RESET direct-call ")
               .append("subset first, then complete local MOVEC context, then ")
               .append("ascending base. A shared base uses its best observed ")
               .append("source; rank is NOT active-VBR probability or proof.\n")
               .append("- Table bytes: read-only current Ghidra memory image at ")
               .append("VBR candidate + (vector number × 4); 256 × 4 bytes. ")
               .append("No inference of a runtime relocation, physical memory map, ")
               .append("active IRQ, ISR invocation, or a prior SIMCR/MM write.\n");
            if(tableScanTruncated)
                out.append("- **INCOMPLETE:** more distinct table bases than ")
                   .append("the bounded scan budget; omitted bases are UNKNOWN.\n");
            if(siteDisplayTruncated)
                out.append("- Site display truncated; source count covers all ")
                   .append("bounded incoming sites.\n");
            if(rows.isEmpty())
                out.append("- No MOVEC-to-VBR source sites observed. ")
                   .append("This does NOT prove VBR was never written.\n");
            else {
                out.append("\n| Function | MOVEC PC | Candidate VBR source | ")
                   .append("RESET relation | Table bytes | CFG incomplete | ")
                   .append("Prior unknown CALL | RESET callgraph incomplete |\n")
                   .append("|---|---|---|---|---|---|---|---|\n");
                for(Row row:rows){
                    out.append("| ").append(hex(row.functionEntry()))
                       .append(" | ").append(hex(row.instruction())).append(" | ")
                       .append(row.sourceValue()==null?"UNKNOWN":hex(row.sourceValue()))
                       .append(" | ").append(row.resetRelation())
                       .append(" | ").append(row.tableState())
                       .append(" | ").append(row.incompleteCfg())
                       .append(" | ").append(row.priorUnknownCall())
                       .append(" | ").append(row.resetGraphIncomplete())
                       .append(" |\n");
                }
            }
            return out.append("\n- **STATIC SOURCE CANDIDATES ONLY:** neither ")
                .append("MOVEC instruction presence nor RESET graph reachability ")
                .append("proves the relocated exception table was selected or ")
                .append("that any ISR was entered.\n\n").toString();
        }
    }
    private static String hex(long value){
        return String.format(Locale.ROOT,"0x%08X",value);
    }
    private static TableState tableState(Long base) {
        if(base==null)return TableState.UNKNOWN_SOURCE_REGISTER;
        if(base>MAX_24BIT)
            return TableState.OUTSIDE_SELECTED_MCU24_RANGE;
        if((base&3)!=0)return TableState.UNALIGNED_SOURCE;
        if(base>MAX_24BIT-(TABLE_BYTES-1))
            return TableState.CROSSES_24BIT_LIMIT;
        return TableState.TABLE_BYTES_CANDIDATE;
    }
    /**
     * Deterministic source-plan over up to MAX_SOURCE_SITES recognized sites.
     * No implicit profile detection: callers must check explicit MC68332
     * selection before offering VBR candidates to this planner.
     */
    public static Plan plan(List<Site> sites,boolean resetRootRecognized,
            boolean resetGraphIncomplete,Set<Long> resetVisited,
            int maxTables,int maxRows) {
        if(sites==null || resetVisited==null ||
                sites.size()>MAX_SOURCE_SITES ||
                resetVisited.size()>MAX_RESET_SOURCE_ENTRIES ||
                maxTables<1 || maxTables>MAX_TABLES || maxRows<1 ||
                maxRows>MAX_REPORTED_SITES)
            throw new IllegalArgumentException("Unbounded VBR source candidates");
        // A malformed/foreign RESET set must not silently grant a MOVEC
        // candidate privileged scan priority. Validate even when RESET
        // root recognition is uncertain and the rank would ignore it.
        // MC68332 is explicitly selected by the Ghidra caller; do not
        // wrap 32-bit CPU32 identities into speculative 24-bit aliases.
        for(Long entry:resetVisited)
            if(entry==null || entry<0 || entry>MAX_24BIT ||
                    (entry&1L)!=0)
                throw new IllegalArgumentException(
                    "Invalid selected-MCU RESET source entry");
        List<Site> ordered=new ArrayList<>(sites);
        if(ordered.contains(null))
            throw new IllegalArgumentException("Null MOVEC site");
        ordered.sort(Comparator.comparingLong(Site::instruction));
        Set<Long> seenPc=new HashSet<>();
        // Rank only for which read-only table receives a bounded scan.
        // 0: observed RESET subset and closed local source;
        // 1: observed RESET subset with CFG/unknown-CALL uncertainty;
        // 2/3: outside observed subset (or unknown RESET root),
        //      with/without local uncertainty. Never a runtime rank.
        Map<Long,Integer> basePriority=new HashMap<>();
        List<Row> rows=new ArrayList<>();
        int unknown=0,invalid=0;
        for(Site site:ordered){
            if(site==null || !seenPc.add(site.instruction()))
                throw new IllegalArgumentException("Duplicate/null MOVEC site");
            TableState table=tableState(site.sourceValue());
            if(table==TableState.UNKNOWN_SOURCE_REGISTER)unknown++;
            else if(table!=TableState.TABLE_BYTES_CANDIDATE)invalid++;
            else {
                boolean seenFromReset=resetRootRecognized &&
                    resetVisited.contains(site.functionEntry());
                boolean localUncertain=site.incompleteCfg() ||
                    site.priorUnknownCall();
                int priority=(seenFromReset?0:2)+(localUncertain?1:0);
                basePriority.merge(site.sourceValue(),priority,Math::min);
            }
            Relation rel=!resetRootRecognized?Relation.RESET_ROOT_UNKNOWN:
                resetVisited.contains(site.functionEntry())?
                    Relation.IN_OBSERVED_RESET_CALL_SUBSET:
                    Relation.OUTSIDE_OBSERVED_RESET_CALL_SUBSET;
            if(rows.size()<maxRows)rows.add(new Row(site.functionEntry(),
                site.instruction(),site.sourceValue(),rel,table,
                site.incompleteCfg(),site.priorUnknownCall(),
                resetGraphIncomplete));
        }
        List<Long> ranked=new ArrayList<>(basePriority.keySet());
        ranked.sort(Comparator.comparingInt(
            (Long base)->basePriority.get(base)).thenComparingLong(Long::longValue));
        List<Long> selected=new ArrayList<>(
            ranked.subList(0,Math.min(maxTables,ranked.size())));
        return new Plan(sites.size(),unknown,invalid,ranked.size(),
            ranked.size()>selected.size(),rows.size()<sites.size(),
            selected,rows);
    }
}
