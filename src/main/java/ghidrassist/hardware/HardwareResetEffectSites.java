package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Read-only join of independently observed instruction PCs with bounded
 * RESET direct-CALL function-entry paths. A join is NOT execution evidence.
 */
public final class HardwareResetEffectSites {
    private HardwareResetEffectSites() {}
    public static final int MAX_SITES=5000;
    public enum Kind { MEMORY_STORE, MOVEC_VBR }
    public enum Status { STATIC_CALL_CHAIN, UNKNOWN_FRONTIER,
        NOT_OBSERVED_WITHIN_BOUND, UNKNOWN_FUNCTION_INVENTORY }
    public record Site(long functionEntry,long instructionPc,Kind kind) {
        public Site {
            if(!address(functionEntry) || !address(instructionPc) ||
                    (functionEntry&1)!=0 || (instructionPc&1)!=0 ||
                    instructionPc<functionEntry || kind==null)
                throw new IllegalArgumentException("Invalid effect source site");
        }
    }
    public record Row(Site site,Status status,List<Long> chain) {
        public Row {
            if(site==null || status==null || chain==null ||
                    chain.size()>HardwareResetHandlerWitness.MAX_DEPTH+1 ||
                    chain.stream().anyMatch(pc->pc==null || !address(pc) || (pc&1)!=0) ||
                    new HashSet<>(chain).size()!=chain.size() ||
                    (status==Status.STATIC_CALL_CHAIN)!=(!chain.isEmpty()) ||
                    !chain.isEmpty() &&
                        chain.get(chain.size()-1)!=site.functionEntry())
                throw new IllegalArgumentException("Contradictory effect site row");
            chain=List.copyOf(chain);
        }
    }
    public record Report(long resetEntry,boolean incomplete,List<Row> rows,
            int omittedSites) {
        public Report {
            if(!address(resetEntry) || (resetEntry&1)!=0 || rows==null || omittedSites<0 ||
                    rows.size()>MAX_SITES ||
                    (long)rows.size()+omittedSites>
                        2L*HardwareDecodedEffectSites.MAX_INSPECTED_INSTRUCTIONS ||
                    omittedSites>0 && !incomplete)
                throw new IllegalArgumentException("Invalid site report");
            Site prior=null;
            Map<Long,Long> ownerByPc=new HashMap<>();
            Map<Long,Long> parents=new HashMap<>();
            Set<Long> visited=new HashSet<>();
            for(Row row:rows) {
                if(row==null || !row.chain().isEmpty() && row.chain().get(0)!=resetEntry ||
                        incomplete && row.status()==Status.NOT_OBSERVED_WITHIN_BOUND ||
                        !incomplete && row.status()==Status.UNKNOWN_FRONTIER ||
                        prior!=null && SITE_ORDER.compare(prior,row.site())>=0)
                    throw new IllegalArgumentException("Contradictory or unordered site report");
                prior=row.site();
                Long owner=ownerByPc.putIfAbsent(prior.instructionPc(),prior.functionEntry());
                if(owner!=null && owner.longValue()!=prior.functionEntry())
                    throw new IllegalArgumentException("Conflicting effect PC ownership");
                visited.addAll(row.chain());
                for(int i=1;i<row.chain().size();i++){
                    Long parent=parents.putIfAbsent(row.chain().get(i),row.chain().get(i-1));
                    if(parent!=null && !parent.equals(row.chain().get(i-1)))
                        throw new IllegalArgumentException("Conflicting RESET effect parent");
                }
            }
            if(visited.size()>HardwareResetHandlerWitness.MAX_NODES)
                throw new IllegalArgumentException("Excessive RESET effect path inventory");
            for(Row row:rows)
                if(visited.contains(row.site().functionEntry()) &&
                        row.status()!=Status.STATIC_CALL_CHAIN)
                    throw new IllegalArgumentException("Visited function has contradictory effect status");
            rows=List.copyOf(rows);
        }
        public String markdown() {
            StringBuilder b=new StringBuilder("## RESET static instruction-site provenance\n\n");
            b.append("RESET ").append(hex(resetEntry))
                .append("; incomplete ").append(incomplete)
                .append("; omitted sites ").append(omittedSites)
                .append(". STATIC ONLY: no executed STORE, active VBR/ISR or physical mapping.\n\n");
            if(omittedSites>0)
                b.append("**RETAINED SITES ONLY:** complete decoded source exceeded the ")
                    .append("site limit. Omitted effect locations and their RESET relation ")
                    .append("remain UNKNOWN; no global negative inference.\n\n");
            for(Row row:rows) {
                b.append("- ").append(row.site().kind()).append(" at ")
                    .append(hex(row.site().instructionPc())).append(" in ")
                    .append(hex(row.site().functionEntry())).append(": ")
                    .append(row.status());
                if(!row.chain().isEmpty())
                    b.append(" via ").append(row.chain().stream()
                        .map(HardwareResetEffectSites::hex)
                        .reduce((a,c)->a+" -> "+c).orElse(""));
                b.append("\n");
            }
            return b.toString();
        }
    }
    private static final Comparator<Site> SITE_ORDER=Comparator
        .comparingLong(Site::functionEntry).thenComparingLong(Site::instructionPc)
        .thenComparing(Site::kind);
    private static boolean address(long x){return x>=0 && x<=0xffffffffL;}
    private static String hex(long x){return String.format(java.util.Locale.ROOT,"0x%08X",x);}
    public static Report correlate(HardwareResetHandlerWitness.Report witness,
            List<HardwareCallEffects.FunctionNode> inventory,List<Site> sites) {
        return correlateRetained(witness,inventory,sites,0);
    }

    /** Package-local: only the decoded inventory may supply omission counts. */
    static Report correlateRetained(HardwareResetHandlerWitness.Report witness,
            List<HardwareCallEffects.FunctionNode> inventory,List<Site> sites,
            int omittedSites) {
        if(witness==null || inventory==null || sites==null ||
                omittedSites<0 ||
                omittedSites>2L*HardwareDecodedEffectSites.MAX_INSPECTED_INSTRUCTIONS ||
                inventory.size()>HardwareCallEffects.MAX_SOURCE_FUNCTIONS ||
                sites.size()>MAX_SITES)
            throw new IllegalArgumentException("Unbounded source inventory");
        Map<Long,HardwareCallEffects.FunctionNode> functions=new HashMap<>();
        for(var node:inventory)
            if(node==null || functions.putIfAbsent(node.entry(),node)!=null)
                throw new IllegalArgumentException("Invalid function inventory");
        // The public witness Report is a display object, not an
        // authenticated CFG certificate. Recompute its bounded direct-CALL
        // source subset from the *supplied* node inventory and refuse any
        // stale or forged STORE/MOVEC/frontier/unresolved provenance. Simply
        // checking a chain's first/last identity would promote a disconnected
        // function into apparently reachable RESET hardware evidence.
        var verified=HardwareResetHandlerWitness.inspect(
            witness.resetEntry(),witness.incomplete(),inventory,List.of());
        if(witness.missingRoot()!=verified.missingRoot() ||
                witness.inspected()!=verified.inspected() ||
                witness.incomplete()!=verified.incomplete() ||
                !witness.frontiers().equals(verified.frontiers()) ||
                witness.omittedFrontierEdges()!=verified.omittedFrontierEdges() ||
                !witness.unresolvedCallSources().equals(
                    verified.unresolvedCallSources()) ||
                !witness.memoryStoreSources().equals(
                    verified.memoryStoreSources()) ||
                !witness.vbrWriteSources().equals(verified.vbrWriteSources()))
            throw new IllegalArgumentException(
                "RESET source graph and STORE/VBR witness do not match");
        Map<Long,List<Long>> stores=new HashMap<>(),vbr=new HashMap<>();
        for(var chain:witness.memoryStoreSources())
            put(stores,chain,witness.resetEntry());
        for(var chain:witness.vbrWriteSources())
            put(vbr,chain,witness.resetEntry());
        if(sites.stream().anyMatch(s->s==null))
            throw new IllegalArgumentException("Null effect site");
        Set<Site> unique=new HashSet<>();
        Map<Long,Long> ownerByPc=new HashMap<>();
        boolean incomplete=witness.incomplete() || omittedSites>0;
        List<Row> rows=new ArrayList<>();
        for(Site site:sites.stream().sorted(SITE_ORDER).toList()) {
            if(site==null || !unique.add(site))
                throw new IllegalArgumentException("Duplicate or null effect site");
            Long owner=ownerByPc.putIfAbsent(site.instructionPc(),site.functionEntry());
            if(owner!=null && owner.longValue()!=site.functionEntry())
                throw new IllegalArgumentException("Effect PC has conflicting function ownership");
            var function=functions.get(site.functionEntry());
            Map<Long,List<Long>> chains=site.kind()==Kind.MEMORY_STORE?stores:vbr;
            // Site evidence and node classification must agree: a source
            // coordinate alone cannot manufacture a reachable effect.
            if(function!=null && !(site.kind()==Kind.MEMORY_STORE?
                    function.memoryStore():function.vbrWrite()))
                throw new IllegalArgumentException("Effect site disagrees with node evidence");
            List<Long> chain=chains.get(site.functionEntry());
            Status status;
            if(chain!=null && function!=null)status=Status.STATIC_CALL_CHAIN;
            else if(!functions.containsKey(site.functionEntry()))
                status=Status.UNKNOWN_FUNCTION_INVENTORY;
            else if(incomplete)status=Status.UNKNOWN_FRONTIER;
            else status=Status.NOT_OBSERVED_WITHIN_BOUND;
            rows.add(new Row(site,status,chain!=null && function!=null?chain:List.of()));
        }
        return new Report(witness.resetEntry(),incomplete,rows,omittedSites);
    }
    private static void put(Map<Long,List<Long>> paths,List<Long> chain,long root) {
        if(chain==null || chain.isEmpty() || chain.get(0)!=root ||
                chain.size()>HardwareResetHandlerWitness.MAX_DEPTH+1 ||
                paths.putIfAbsent(chain.get(chain.size()-1),List.copyOf(chain))!=null)
            throw new IllegalArgumentException("Invalid source path provenance");
    }
}
