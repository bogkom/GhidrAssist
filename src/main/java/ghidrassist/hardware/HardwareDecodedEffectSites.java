package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Independent, bounded source inventory of Ghidra-decoded instruction sites.
 * Decoded STORE is a p-code memory write; MOVEC/VBR requires a VBR destination
 * register operand. Neither establishes runtime execution or active VBR.
 */
public final class HardwareDecodedEffectSites {
    private HardwareDecodedEffectSites() {}
    public static final int MAX_INSPECTED_INSTRUCTIONS=200_000;
    public record Decoded(long functionEntry, long instructionPc,
            boolean pcodeMemoryStore, boolean movecToVbr) {
        public Decoded {
            if(functionEntry<0 || functionEntry>0xffffffffL ||
                    instructionPc<functionEntry || instructionPc>0xffffffffL ||
                    (functionEntry&1)!=0 || (instructionPc&1)!=0)
                throw new IllegalArgumentException("Invalid decoded instruction coordinate");
        }
    }
    /**
     * Derived decoded-site inventory. Construction is sealed so callers
     * cannot mint a complete-looking source result and feed it into RESET
     * correlation without passing through the bounded collect(...) policy.
     */
    public static final class Result {
        private final List<HardwareResetEffectSites.Site> sites;
        private final boolean incomplete;
        private final int omitted;
        private final int inspected;
        private final boolean sourceIncomplete;

        private Result(List<HardwareResetEffectSites.Site> sites,
                boolean incomplete,int omitted,int inspected,
                boolean sourceIncomplete) {
            if(sites==null || sites.size()>HardwareResetEffectSites.MAX_SITES ||
                    omitted<0 || inspected<0 ||
                    inspected>MAX_INSPECTED_INSTRUCTIONS ||
                    sites.size()+(long)omitted>inspected*2L ||
                    incomplete!=(sourceIncomplete || omitted>0))
                throw new IllegalArgumentException("Invalid decoded site inventory");
            var ownerByPc=new java.util.HashMap<Long,Long>();
            HardwareResetEffectSites.Site prior=null;
            for(var site:sites) {
                if(site==null || prior!=null && SITE_ORDER.compare(prior,site)>=0)
                    throw new IllegalArgumentException("Noncanonical decoded site inventory");
                Long owner=ownerByPc.putIfAbsent(site.instructionPc(),site.functionEntry());
                if(owner!=null && owner.longValue()!=site.functionEntry())
                    throw new IllegalArgumentException("Conflicting decoded PC ownership");
                prior=site;
            }
            if(ownerByPc.size()>inspected)
                throw new IllegalArgumentException("More decoded PCs than inspected instructions");
            this.sites=List.copyOf(sites);
            this.incomplete=incomplete;
            this.omitted=omitted;
            this.inspected=inspected;
            this.sourceIncomplete=sourceIncomplete;
        }

        public List<HardwareResetEffectSites.Site> sites(){ return sites; }
        public boolean incomplete(){ return incomplete; }
        public int omitted(){ return omitted; }
        public int inspected(){ return inspected; }
        public boolean sourceIncomplete(){ return sourceIncomplete; }

        /** A bounded join is allowed only when all decoded source evidence is present. */
        public HardwareResetEffectSites.Report correlate(
                HardwareResetHandlerWitness.Report witness,
                List<HardwareCallEffects.FunctionNode> functions) {
            if(incomplete || omitted!=0)
                throw new IllegalStateException("Incomplete decoded instruction inventory");
            return HardwareResetEffectSites.correlate(witness,functions,sites);
        }

        /**
         * Explicit retained-source report: only a complete underlying
         * instruction scan may use this path. Undefined bytes, ambiguous
         * ownership, malformed p-code and other source gaps still refuse
         * correlation. Display-only omissions are carried into the report,
         * never interpreted as an absence of effects.
         */
        public HardwareResetEffectSites.Report correlateRetained(
                HardwareResetHandlerWitness.Report witness,
                List<HardwareCallEffects.FunctionNode> functions) {
            if(sourceIncomplete)
                throw new IllegalStateException("Incomplete decoded instruction source");
            return HardwareResetEffectSites.correlateRetained(
                witness,functions,sites,omitted);
        }

        @Override public boolean equals(Object other) {
            if(this==other)return true;
            if(!(other instanceof Result result))return false;
            return incomplete==result.incomplete &&
                omitted==result.omitted &&
                inspected==result.inspected &&
                sourceIncomplete==result.sourceIncomplete &&
                sites.equals(result.sites);
        }

        @Override public int hashCode() {
            return Objects.hash(sites,incomplete,omitted,inspected,sourceIncomplete);
        }

        @Override public String toString() {
            return "Result[sites="+sites+", incomplete="+incomplete+
                ", omitted="+omitted+", inspected="+inspected+
                ", sourceIncomplete="+sourceIncomplete+"]";
        }
    }
    private static final Comparator<HardwareResetEffectSites.Site> SITE_ORDER=
        Comparator.comparingLong(HardwareResetEffectSites.Site::functionEntry)
            .thenComparingLong(HardwareResetEffectSites.Site::instructionPc)
            .thenComparing(HardwareResetEffectSites.Site::kind);

    public static Result collect(List<Decoded> decoded, boolean sourceIncomplete) {
        return collect(decoded,sourceIncomplete,HardwareResetEffectSites.MAX_SITES);
    }
    public static Result collect(List<Decoded> decoded, boolean sourceIncomplete,int maxSites) {
        return collect(decoded,sourceIncomplete,maxSites,decoded==null?0:decoded.size());
    }

    /**
     * The Listing adapter counts every inspected instruction, including
     * rejected coordinates. Those rejected records are not effect evidence.
     * A difference between inspected and accepted coordinates must explicitly
     * mark source incompleteness, never just display loss.
     */
    static Result collect(List<Decoded> decoded, boolean sourceIncomplete,
            int maxSites,int inspectedInstructions) {
        if(decoded==null || inspectedInstructions<decoded.size() ||
                inspectedInstructions>MAX_INSPECTED_INSTRUCTIONS ||
                (inspectedInstructions!=decoded.size() && !sourceIncomplete) ||
                maxSites<1 || maxSites>HardwareResetEffectSites.MAX_SITES)
            throw new IllegalArgumentException("Invalid bounded decoded source");
        // Canonicalize before applying the cap: input traversal order must not
        // decide which evidence survives a bounded, incomplete inventory.
        List<HardwareResetEffectSites.Site> candidates=new ArrayList<>();
        Set<Long> coordinates=new HashSet<>();
        for(Decoded d:decoded) {
            if(d==null || !coordinates.add(d.instructionPc()))
                throw new IllegalArgumentException("Null/duplicate decoded instruction PC");
            if(d.pcodeMemoryStore())
                candidates.add(new HardwareResetEffectSites.Site(d.functionEntry(),
                    d.instructionPc(),HardwareResetEffectSites.Kind.MEMORY_STORE));
            if(d.movecToVbr())
                candidates.add(new HardwareResetEffectSites.Site(d.functionEntry(),
                    d.instructionPc(),HardwareResetEffectSites.Kind.MOVEC_VBR));
        }
        candidates.sort(SITE_ORDER);
        int retained=Math.min(candidates.size(),maxSites);
        int omitted=candidates.size()-retained;
        List<HardwareResetEffectSites.Site> out=new ArrayList<>(candidates.subList(0,retained));
        return new Result(out,sourceIncomplete || omitted>0,omitted,inspectedInstructions,sourceIncomplete);
    }
}
