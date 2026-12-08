package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * GA-01/02/03/11: read-only co-location of source-proven indirect JSR
 * MAY-SIMCR effects with MOVEC-to-VBR sites in the SAME function.
 *
 * This is NOT an interprocedural edge, CFG path, operation order, active
 * MM/VBR, ISR execution, hardware proof or authorization to Apply.
 */
public final class HardwareResetIndirectVbrCorrelation {
    private HardwareResetIndirectVbrCorrelation() {}
    public static final int MAX_INDIRECT_SOURCES=64;
    public static final int MAX_VBR_SOURCES=32;
    public static final int MAX_DISPLAY=32;
    private static final long MCU_MAX=0xffffffL;

    public record Indirect(long caller,long pc,long target,
            boolean mayMm,boolean uncertain) {
        public Indirect {
            if(caller<0 || caller>MCU_MAX || pc<caller || pc>MCU_MAX ||
                    target<0 || target>MCU_MAX ||
                    (caller&1)!=0 || (pc&1)!=0 || (target&1)!=0)
                throw new IllegalArgumentException("Invalid indirect JSR source");
        }
    }
    public record Vbr(long function,long pc,Long tableBase,
            boolean uncertain) {
        public Vbr {
            if(function<0 || function>MCU_MAX || pc<function || pc>MCU_MAX ||
                    (function&1)!=0 || (pc&1)!=0 ||
                    tableBase!=null && (tableBase<0 || tableBase>MCU_MAX))
                throw new IllegalArgumentException("Invalid MOVEC source");
        }
    }
    /**
     * A receipt can only be created after graph/root validation below.
     * Its constructor is private and it is tied to the exact immutable
     * inventory plus canonical source-function entry set. Reusing a receipt
     * with altered rows/reset flags/omission counts fails in SourceInventory.
     */
    public static final class SourceBinding {
        private final List<Indirect> indirect;
        private final List<Vbr> vbr;
        private final Set<Long> resetVisited;
        private final boolean resetRecognized,resetIncomplete;
        private final int omittedIndirect,omittedVbr;
        private final Set<Long> functionEntries;
        private final Long resetRoot;
        private SourceBinding(List<Indirect> indirect,List<Vbr> vbr,
                Set<Long> resetVisited,boolean resetRecognized,
                boolean resetIncomplete,int omittedIndirect,int omittedVbr,
                Set<Long> functionEntries,Long resetRoot) {
            this.indirect=List.copyOf(indirect);
            this.vbr=List.copyOf(vbr);
            this.resetVisited=Set.copyOf(resetVisited);
            this.resetRecognized=resetRecognized;
            this.resetIncomplete=resetIncomplete;
            this.omittedIndirect=omittedIndirect;
            this.omittedVbr=omittedVbr;
            this.functionEntries=Set.copyOf(functionEntries);
            this.resetRoot=resetRoot;
        }
        private boolean matches(List<Indirect> indirect,List<Vbr> vbr,
                Set<Long> resetVisited,boolean resetRecognized,
                boolean resetIncomplete,int omittedIndirect,int omittedVbr) {
            if(!this.indirect.equals(indirect) || !this.vbr.equals(vbr) ||
                    !this.resetVisited.equals(resetVisited) ||
                    this.resetRecognized!=resetRecognized ||
                    this.resetIncomplete!=resetIncomplete ||
                    this.omittedIndirect!=omittedIndirect ||
                    this.omittedVbr!=omittedVbr)
                return false;
            if(resetRoot!=null && !functionEntries.contains(resetRoot) ||
                    !functionEntries.containsAll(resetVisited))
                return false;
            for(Indirect item:indirect)
                if(!functionEntries.contains(item.caller()) ||
                        !functionEntries.contains(item.target()))
                    return false;
            for(Vbr item:vbr)
                if(!functionEntries.contains(item.function()))
                    return false;
            return true;
        }
    }

    /**
     * Bounded immutable input inventory for revision-scoped on-demand pages.
     * This is deliberately NOT serialized by the completed CFG disk cache.
     * Callers must refuse pagination of a restored report without inventory.
     */
    public record SourceInventory(List<Indirect> indirect,List<Vbr> vbr,
            Set<Long> resetVisited,boolean resetRecognized,
            boolean resetIncomplete,int omittedIndirect,int omittedVbr,
            SourceBinding binding) {
        /** Legacy/source-only construction: structurally valid but not source-bound. */
        public SourceInventory(List<Indirect> indirect,List<Vbr> vbr,
                Set<Long> resetVisited,boolean resetRecognized,
                boolean resetIncomplete,int omittedIndirect,int omittedVbr) {
            this(indirect,vbr,resetVisited,resetRecognized,resetIncomplete,
                omittedIndirect,omittedVbr,null);
        }
        public SourceInventory {
            if(indirect==null || vbr==null || resetVisited==null ||
                    indirect.size()>MAX_INDIRECT_SOURCES ||
                    vbr.size()>MAX_VBR_SOURCES ||
                    resetVisited.size()>HardwareCallEffects.MAX_SOURCE_FUNCTIONS ||
                    omittedIndirect<0 || omittedVbr<0)
                throw new IllegalArgumentException("Unbounded source inventory");
            indirect=List.copyOf(indirect);
            vbr=List.copyOf(vbr);
            resetVisited=Set.copyOf(resetVisited);
            // Use the same duplicate/source-coordinate checks as pagination.
            HardwareResetIndirectVbrCorrelation.page(indirect,vbr,
                resetVisited,resetRecognized,resetIncomplete,
                omittedIndirect,omittedVbr,0,MAX_DISPLAY);
            if(binding!=null && !binding.matches(indirect,vbr,resetVisited,
                    resetRecognized,resetIncomplete,omittedIndirect,omittedVbr))
                throw new IllegalArgumentException(
                    "Source binding does not match retained inventory");
        }
        public boolean sourceBound() { return binding!=null; }
        public Result page(int offset,int limit) {
            return HardwareResetIndirectVbrCorrelation.page(indirect,vbr,
                resetVisited,resetRecognized,resetIncomplete,
                omittedIndirect,omittedVbr,offset,limit);
        }
        /** Production/Automation page: legacy manually assembled inventory is refused. */
        public Result sourceBoundPage(int offset,int limit) {
            if(!sourceBound())
                throw new IllegalStateException(
                    "SOURCE_INVENTORY_NOT_SOURCE_BOUND");
            return page(offset,limit);
        }
    }

    private static Set<Long> callEntries(
            List<HardwareCallEffects.FunctionNode> graph) {
        if(graph==null || graph.size()>HardwareCallEffects.MAX_SOURCE_FUNCTIONS)
            throw new IllegalArgumentException("Invalid source CALL graph");
        Set<Long> entries=new HashSet<>();
        for(var node:graph)
            if(node==null || !entries.add(node.entry()))
                throw new IllegalArgumentException(
                    "Duplicate/null source CALL function");
        return Set.copyOf(entries);
    }

    private static Set<Long> mmEntries(
            List<HardwareInterproceduralMmEffects.FunctionNode> graph) {
        if(graph==null || graph.size()>HardwareCallEffects.MAX_SOURCE_FUNCTIONS)
            throw new IllegalArgumentException("Invalid source MM graph");
        Set<Long> entries=new HashSet<>();
        for(var node:graph)
            if(node==null || !entries.add(node.entry()))
                throw new IllegalArgumentException(
                    "Duplicate/null source MM function");
        return Set.copyOf(entries);
    }

    /**
     * Production retained snapshot. The RESET set is replayed from the same
     * direct-CALL graph, the CALL and MM graphs must describe the exact same
     * function-entry universe, every indirect caller+target must belong to it,
     * and every MOVEC owner must belong to it. An indirect target is NOT
     * required to be a direct callee; no direct edge is invented.
     */
    public static SourceInventory sourceBound(
            List<Indirect> indirect,List<Vbr> vbr,Long resetRoot,
            Set<Long> resetVisited,boolean resetRecognized,
            boolean resetIncomplete,int omittedIndirect,int omittedVbr,
            List<HardwareCallEffects.FunctionNode> callGraph,
            List<HardwareInterproceduralMmEffects.FunctionNode> mmGraph) {
        if(indirect==null || vbr==null || resetVisited==null ||
                indirect.size()>MAX_INDIRECT_SOURCES ||
                vbr.size()>MAX_VBR_SOURCES ||
                resetVisited.size()>HardwareCallEffects.MAX_SOURCE_FUNCTIONS ||
                omittedIndirect<0 || omittedVbr<0)
            throw new IllegalArgumentException(
                "Missing or unbounded source inventory");
        Set<Long> calls=callEntries(callGraph);
        Set<Long> mm=mmEntries(mmGraph);
        if(!calls.equals(mm))
            throw new IllegalArgumentException(
                "CALL/MM source graphs describe different function inventories");
        Map<Long,List<Long>> directShape=new HashMap<>();
        for(var node:callGraph)directShape.put(node.entry(),node.directCallees());
        for(var node:mmGraph)
            if(!Objects.equals(directShape.get(node.entry()),node.calls()))
                throw new IllegalArgumentException(
                    "CALL/MM source graphs describe different direct adjacency");
        HardwareResetFlow.requireSourceBound(resetRoot,resetRecognized,
            resetIncomplete,resetVisited,callGraph);
        for(Indirect item:indirect)
            if(item==null || !calls.contains(item.caller()) ||
                    !calls.contains(item.target()))
                throw new IllegalArgumentException(
                    "Indirect caller/target missing from source graph");
        for(Vbr item:vbr)
            if(item==null || !calls.contains(item.function()))
                throw new IllegalArgumentException(
                    "MOVEC owner missing from source graph");
        SourceBinding receipt=new SourceBinding(indirect,vbr,resetVisited,
            resetRecognized,resetIncomplete,omittedIndirect,omittedVbr,
            calls,resetRoot);
        return new SourceInventory(indirect,vbr,resetVisited,resetRecognized,
            resetIncomplete,omittedIndirect,omittedVbr,receipt);
    }

    /**
     * GA-01/11: function-level coverage of the retained, bounded source
     * inventory, including source sites that have NO same-function partner.
     * These counts describe decoded source locations, never absence of
     * hardware effects. Omitted witnesses and incomplete RESET traversal
     * prevent any negative inference.
     */
    public record SourceCoverage(int functionsWithBoth,
            int indirectOnlyFunctions,int vbrOnlyFunctions,
            int indirectOnlySites,int vbrOnlySites,
            int resetVisitedFunctionsWithBoth,
            boolean inventoryIncomplete) {
        public SourceCoverage {
            if(functionsWithBoth<0 || indirectOnlyFunctions<0 ||
                    vbrOnlyFunctions<0 || indirectOnlySites<0 ||
                    vbrOnlySites<0 || resetVisitedFunctionsWithBoth<0 ||
                    resetVisitedFunctionsWithBoth>functionsWithBoth)
                throw new IllegalArgumentException("Invalid source coverage");
        }
    }

    public static SourceCoverage coverage(SourceInventory inventory) {
        if(inventory==null)throw new IllegalArgumentException("Missing source inventory");
        Map<Long,Integer> indirectByFunction=new HashMap<>();
        Map<Long,Integer> vbrByFunction=new HashMap<>();
        for(Indirect item:inventory.indirect())
            indirectByFunction.merge(item.caller(),1,Integer::sum);
        for(Vbr item:inventory.vbr())
            vbrByFunction.merge(item.function(),1,Integer::sum);
        int both=0,onlyIndirectFunctions=0,onlyVbrFunctions=0;
        int onlyIndirectSites=0,onlyVbrSites=0,resetBoth=0;
        for(Map.Entry<Long,Integer> entry:indirectByFunction.entrySet()) {
            if(vbrByFunction.containsKey(entry.getKey())) {
                both++;
                if(inventory.resetRecognized() &&
                        inventory.resetVisited().contains(entry.getKey()))
                    resetBoth++;
            } else {
                onlyIndirectFunctions++;
                onlyIndirectSites+=entry.getValue();
            }
        }
        for(Map.Entry<Long,Integer> entry:vbrByFunction.entrySet())
            if(!indirectByFunction.containsKey(entry.getKey())) {
                onlyVbrFunctions++;
                onlyVbrSites+=entry.getValue();
            }
        return new SourceCoverage(both,onlyIndirectFunctions,
            onlyVbrFunctions,onlyIndirectSites,onlyVbrSites,resetBoth,
            inventory.omittedIndirect()>0 || inventory.omittedVbr()>0 ||
            inventory.resetIncomplete() || !inventory.resetRecognized());
    }

    public enum ResetRelation {
        IN_OBSERVED_RESET_CALL_SUBSET,
        OUTSIDE_OBSERVED_RESET_CALL_SUBSET,
        RESET_ROOT_UNKNOWN
    }
    public record Pair(long function,long indirectPc,long indirectTarget,
            long vbrPc,Long candidateVbrBase,
            ResetRelation resetRelation,boolean resetGraphIncomplete,
            boolean mayMm,boolean uncertain) {
        public Pair {
            // Public source results can be reconstructed outside the
            // trusted Listing adapter. Never print a fabricated 32-bit
            // address as an exact selected-MC68332 instruction witness.
            if(function<0 || function>MCU_MAX || (function&1)!=0 ||
                    indirectPc<function || indirectPc>MCU_MAX ||
                    (indirectPc&1)!=0 ||
                    indirectTarget<0 || indirectTarget>MCU_MAX ||
                    (indirectTarget&1)!=0 ||
                    vbrPc<function || vbrPc>MCU_MAX || (vbrPc&1)!=0 ||
                    indirectPc==vbrPc ||
                    candidateVbrBase!=null &&
                        (candidateVbrBase<0 || candidateVbrBase>MCU_MAX) ||
                    resetRelation==null ||
                    resetRelation==ResetRelation.RESET_ROOT_UNKNOWN &&
                        !resetGraphIncomplete)
                throw new IllegalArgumentException(
                    "Invalid selected-MCU static JSR/MOVEC source pair");
        }
    }
    public record Result(int indirectSources,int vbrSources,
            int colocatedPairs,int omittedIndirect,int omittedVbr,
            boolean displayTruncated,boolean resetRootRecognized,
            boolean resetGraphIncomplete,List<Pair> rows,
            int pageOffset,int pageLimit,int nextOffset,boolean hasMore) {
        public Result {
            if(rows==null || rows.stream().anyMatch(Objects::isNull) ||
                    indirectSources<0 || indirectSources>MAX_INDIRECT_SOURCES ||
                    vbrSources<0 || vbrSources>MAX_VBR_SOURCES ||
                    colocatedPairs<0 ||
                    colocatedPairs>indirectSources*vbrSources ||
                    omittedIndirect<0 || omittedVbr<0 ||
                    pageOffset<0 || pageOffset>MAX_INDIRECT_SOURCES*MAX_VBR_SOURCES ||
                    pageLimit<1 || pageLimit>MAX_DISPLAY ||
                    rows.size()!=Math.min(pageLimit,
                        Math.max(0,colocatedPairs-pageOffset)) ||
                    nextOffset!=pageOffset+rows.size() ||
                    hasMore!=(nextOffset<colocatedPairs) ||
                    displayTruncated!=(colocatedPairs>rows.size()))
                throw new IllegalArgumentException("Inconsistent source page");
            // A caller can construct public Result/Pair records. Recheck
            // source-instruction identity and RESET relationship across the
            // displayed page, not merely its visible pagination counters.
            Map<Long,Pair> byJsrPc=new HashMap<>();
            Map<Long,Pair> byMovecPc=new HashMap<>();
            Map<Long,ResetRelation> byFunction=new HashMap<>();
            Pair previous=null;
            for(Pair row:rows) {
                if(previous!=null && comparePairs(previous,row)>=0 ||
                        !resetRootRecognized &&
                            row.resetRelation()!=ResetRelation.RESET_ROOT_UNKNOWN ||
                        resetRootRecognized &&
                            row.resetRelation()==ResetRelation.RESET_ROOT_UNKNOWN ||
                        row.resetGraphIncomplete()!=
                            (resetGraphIncomplete || !resetRootRecognized))
                    throw new IllegalArgumentException(
                        "Contradictory RESET/JSR/MOVEC page identity");
                Pair jsr=byJsrPc.putIfAbsent(row.indirectPc(),row);
                if(jsr!=null && (jsr.function()!=row.function() ||
                        jsr.indirectTarget()!=row.indirectTarget() ||
                        jsr.mayMm()!=row.mayMm()))
                    throw new IllegalArgumentException(
                        "Same indirect JSR PC has conflicting target/MM source");
                Pair movec=byMovecPc.putIfAbsent(row.vbrPc(),row);
                if(movec!=null && (movec.function()!=row.function() ||
                        !Objects.equals(movec.candidateVbrBase(),
                            row.candidateVbrBase())))
                    throw new IllegalArgumentException(
                        "Same MOVEC PC has conflicting VBR source");
                ResetRelation relation=byFunction.putIfAbsent(
                    row.function(),row.resetRelation());
                if(relation!=null && relation!=row.resetRelation())
                    throw new IllegalArgumentException(
                        "Same function has conflicting RESET membership");
                previous=row;
            }
            for(Long pc:byJsrPc.keySet())
                if(byMovecPc.containsKey(pc))
                    throw new IllegalArgumentException(
                        "JSR and MOVEC source instructions overlap");
            rows=List.copyOf(rows);
        }
        private static int comparePairs(Pair left,Pair right) {
            int c=Long.compare(left.function(),right.function());
            if(c!=0)return c;
            c=Long.compare(left.indirectPc(),right.indirectPc());
            if(c!=0)return c;
            c=Long.compare(left.indirectTarget(),right.indirectTarget());
            if(c!=0)return c;
            return Long.compare(left.vbrPc(),right.vbrPc());
        }
        private static String hex(long n) {
            return String.format(Locale.ROOT,"0x%08X",n);
        }
        public String markdown() {
            StringBuilder b=new StringBuilder(
                "## RESET / indirect MMIO / VBR source co-location (GA-01/02/03/11)\n\n")
                .append("- **STATIC SAME-FUNCTION SOURCE CO-LOCATION ONLY**. ")
                .append("A byte-witnessed indirect JSR MAY reach a SIMCR/MM ")
                .append("STORE in its target subtree; a separate MOVEC ")
                .append("instruction MAY source a VBR table. Matching ")
                .append("function identity does NOT establish a path between ")
                .append("the instructions, their execution order, a direct ")
                .append("CALL edge, active SIMCR/MM, selected VBR, an ISR or ")
                .append("Review/Apply permission. RESET graph membership is ")
                .append("only bounded static direct-CALL reachability.\n")
                .append("- Indirect JSR sources: ").append(indirectSources)
                .append("; MOVEC-to-VBR sources: ").append(vbrSources)
                .append("; co-located pairs: ").append(colocatedPairs)
                .append("; displayed: ").append(rows.size())
                .append("; page offset: ").append(pageOffset)
                .append("; page limit: ").append(pageLimit)
                .append("; next offset: ").append(nextOffset)
                .append("; has more pages: ").append(hasMore)
                .append("; omitted indirect witnesses: ").append(omittedIndirect)
                .append("; omitted MOVEC sites: ").append(omittedVbr)
                .append("; RESET root recognized: ").append(resetRootRecognized)
                .append("; RESET graph incomplete: ").append(resetGraphIncomplete)
                .append(".\n");
            if(omittedIndirect>0 || omittedVbr>0 || displayTruncated)
                b.append("- **INCOMPLETE SOURCE INVENTORY/DISPLAY**: omitted ")
                    .append("matches and effects remain UNKNOWN.\n");
            if(rows.isEmpty())
                b.append("- No co-located pair in the bounded sources; ")
                    .append("NOT proof of absent indirect MMIO or VBR.\n");
            else {
                b.append("\n| Function | Indirect JSR PC | MAY target | MOVEC PC | ")
                    .append("Candidate VBR base | RESET relation | MM MAY | ")
                    .append("Unknown source/CFG | RESET incomplete |\n")
                    .append("|---|---|---|---|---|---|---|---|---|\n");
                for(Pair p:rows)
                    b.append("| ").append(hex(p.function()))
                     .append(" | ").append(hex(p.indirectPc()))
                     .append(" | ").append(hex(p.indirectTarget()))
                     .append(" | ").append(hex(p.vbrPc()))
                     .append(" | ").append(p.candidateVbrBase()==null?
                         "UNKNOWN":hex(p.candidateVbrBase()))
                     .append(" | ").append(p.resetRelation())
                     .append(" | ").append(p.mayMm()?"STATIC_MAY_MM":"UNKNOWN")
                     .append(" | ").append(p.uncertain())
                     .append(" | ").append(p.resetGraphIncomplete())
                     .append(" |\n");
            }
            return b.append("\n").toString();
        }
    }

    public static Result inspect(List<Indirect> indirect,List<Vbr> vbr,
            Set<Long> resetVisited,boolean resetRootRecognized,
            boolean resetGraphIncomplete,int omittedIndirect,int omittedVbr,
            int maxRows) {
        return page(indirect,vbr,resetVisited,resetRootRecognized,
            resetGraphIncomplete,omittedIndirect,omittedVbr,0,maxRows);
    }

    /**
     * GA-12/18: bounded deterministic offset/limit window over ALL observed
     * same-function source pairs. No unbounded list of candidate pairs is
     * materialized; each page repeats complete inventory/omission counts.
     *
     * A caller rendering this page must use the same exact-revision
     * HardwareJointSourcePublication gate as the first report page.
     * Offset is an index in the ordered SOURCE inventory, not Ghidra
     * address space or a durable cross-revision cursor.
     */
    public static Result page(List<Indirect> indirect,List<Vbr> vbr,
            Set<Long> resetVisited,boolean resetRootRecognized,
            boolean resetGraphIncomplete,int omittedIndirect,int omittedVbr,
            int offset,int limit) {
        if(indirect==null || vbr==null || resetVisited==null ||
                indirect.size()>MAX_INDIRECT_SOURCES ||
                vbr.size()>MAX_VBR_SOURCES || omittedIndirect<0 ||
                omittedVbr<0 || offset<0 ||
                offset>MAX_INDIRECT_SOURCES*MAX_VBR_SOURCES ||
                limit<1 || limit>MAX_DISPLAY)
            throw new IllegalArgumentException("Invalid bounded source join");
        for(Long entry:resetVisited)
            if(entry==null || entry<0 || entry>MCU_MAX || (entry&1)!=0)
                throw new IllegalArgumentException("Invalid RESET source entry");
        List<Indirect> jsrs=new ArrayList<>(indirect);
        List<Vbr> movecs=new ArrayList<>(vbr);
        if(jsrs.contains(null) || movecs.contains(null))
            throw new IllegalArgumentException("Missing source witness");
        jsrs.sort(Comparator.comparingLong(Indirect::caller)
            .thenComparingLong(Indirect::pc).thenComparingLong(Indirect::target));
        movecs.sort(Comparator.comparingLong(Vbr::function)
            .thenComparingLong(Vbr::pc));
        Set<Long> indirectPcs=new HashSet<>(),vbrPcs=new HashSet<>();
        for(Indirect jsr:jsrs)
            if(!indirectPcs.add(jsr.pc()))
                throw new IllegalArgumentException("Duplicate indirect PC");
        for(Vbr movec:movecs)
            if(!vbrPcs.add(movec.pc()))
                throw new IllegalArgumentException("Duplicate MOVEC PC");
        // A single decoded instruction address cannot simultaneously be
        // JSR (An) and MOVEC-to-VBR. A forged or mixed-revision inventory
        // must never manufacture same-PC hardware co-location proof,
        // even when both source lists are individually duplicate-free.
        for(Long callPc:indirectPcs)
            if(vbrPcs.contains(callPc))
                throw new IllegalArgumentException(
                    "Indirect JSR and MOVEC claim the same instruction PC");
        List<Pair> rows=new ArrayList<>();
        int count=0;
        for(Indirect jsr:jsrs)
            for(Vbr movec:movecs) {
                if(jsr.caller()!=movec.function())continue;
                count++;
                if(count<=offset || rows.size()>=limit)continue;
                ResetRelation relation=!resetRootRecognized?
                    ResetRelation.RESET_ROOT_UNKNOWN:
                    resetVisited.contains(jsr.caller())?
                        ResetRelation.IN_OBSERVED_RESET_CALL_SUBSET:
                        ResetRelation.OUTSIDE_OBSERVED_RESET_CALL_SUBSET;
                rows.add(new Pair(jsr.caller(),jsr.pc(),jsr.target(),
                    movec.pc(),movec.tableBase(),relation,
                    resetGraphIncomplete || !resetRootRecognized,
                    jsr.mayMm(),jsr.uncertain()||movec.uncertain()||
                        movec.tableBase()==null));
            }
        int nextOffset=offset+rows.size();
        return new Result(jsrs.size(),movecs.size(),count,
            omittedIndirect,omittedVbr,count>rows.size(),
            resetRootRecognized,resetGraphIncomplete,rows,
            offset,limit,nextOffset,nextOffset<count);
    }
}
