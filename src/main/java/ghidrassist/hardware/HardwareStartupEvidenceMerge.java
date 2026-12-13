package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Read-only join of Ghidra Listing/XREF and CFG/P-code observations.
 * One instruction may appear in both inputs: it must never become
 * two executed writes or two distinct configuration epochs.
 */
public final class HardwareStartupEvidenceMerge {
    private HardwareStartupEvidenceMerge(){}
    public static final int MAX_SOURCE_OBSERVATIONS=200000;
    public enum Source { LISTING_REFERENCE, CFG_PCODE }
    public enum Status {
        REFERENCE_ONLY, FULL_BYTE_LITERAL_CANDIDATE,
        FULL_WORD_LITERAL_CANDIDATE,
        UNKNOWN_VALUE_OR_WIDTH, CONFLICTING_EVIDENCE
    }
    public record Observation(long function,long pc,long registerAddress,
            String candidateRegister,Source source,boolean possibleWrite,
            int widthBits,Integer literalWord,boolean uncertain) {
        public Observation {
            if(function<0 || pc<function || (function&1)!=0 || (pc&1)!=0 ||
                    registerAddress< -1 ||
                    candidateRegister==null || candidateRegister.isBlank() ||
                    source==null || (widthBits!=0 && widthBits!=8 &&
                        widthBits!=16 && widthBits!=32) ||
                    literalWord!=null && (literalWord<0 || literalWord>0xffff ||
                        widthBits==8 && literalWord>0xff) ||
                    !possibleWrite && literalWord!=null ||
                    registerAddress<0 && source!=Source.CFG_PCODE)
                throw new IllegalArgumentException("Invalid source observation");
        }
    }
    public static final class Row {
        private final long function;
        private final long pc;
        private final long registerAddress;
        private final String candidateRegister;
        private final Set<Source> sources;
        private final boolean possibleWrite;
        private final int widthBits;
        private final Integer literalWord;
        private final Status status;
        private final boolean conditionalOrUncertain;

        private Row(long function,long pc,long registerAddress,String candidateRegister,
                Set<Source> sources,boolean possibleWrite,int widthBits,
                Integer literalWord,Status status,boolean conditionalOrUncertain) {
            if(function<0 || pc<function || (function&1)!=0 || (pc&1)!=0 ||
                    registerAddress<0 ||
                    candidateRegister==null || candidateRegister.isBlank() ||
                    sources==null || sources.isEmpty() || status==null ||
                    (widthBits!=0 && widthBits!=8 &&
                        widthBits!=16 && widthBits!=32) ||
                    literalWord!=null && (literalWord<0 || literalWord>0xffff ||
                        widthBits==8 && literalWord>0xff))
                throw new IllegalArgumentException("Invalid reconciled source row");
            boolean valid=switch(status) {
                case REFERENCE_ONLY ->
                    !possibleWrite && widthBits==0 && literalWord==null;
                case FULL_BYTE_LITERAL_CANDIDATE ->
                    possibleWrite && widthBits==8 && literalWord!=null;
                case FULL_WORD_LITERAL_CANDIDATE ->
                    possibleWrite && widthBits==16 && literalWord!=null;
                case UNKNOWN_VALUE_OR_WIDTH ->
                    possibleWrite && literalWord==null;
                case CONFLICTING_EVIDENCE ->
                    literalWord==null && conditionalOrUncertain;
            };
            if(!valid)
                throw new IllegalArgumentException(
                    "Contradictory reconciled source row");
            this.function=function;
            this.pc=pc;
            this.registerAddress=registerAddress;
            this.candidateRegister=candidateRegister;
            this.sources=Set.copyOf(sources);
            this.possibleWrite=possibleWrite;
            this.widthBits=widthBits;
            this.literalWord=literalWord;
            this.status=status;
            this.conditionalOrUncertain=conditionalOrUncertain;
        }

        public long function(){ return function; }
        public long pc(){ return pc; }
        public long registerAddress(){ return registerAddress; }
        public String candidateRegister(){ return candidateRegister; }
        public Set<Source> sources(){ return sources; }
        public boolean possibleWrite(){ return possibleWrite; }
        public int widthBits(){ return widthBits; }
        public Integer literalWord(){ return literalWord; }
        public Status status(){ return status; }
        public boolean conditionalOrUncertain(){ return conditionalOrUncertain; }

        public HardwareStartupConfig.Site forStartup() {
            return forStartup(false);
        }
        public HardwareStartupConfig.Site forStartup(boolean unknownAliasSameFunction) {
            return new HardwareStartupConfig.Site(function,pc,candidateRegister,
                possibleWrite,status==Status.FULL_WORD_LITERAL_CANDIDATE?
                    literalWord:null,conditionalOrUncertain||unknownAliasSameFunction);
        }

        @Override public boolean equals(Object other) {
            if(this==other)return true;
            if(!(other instanceof Row row))return false;
            return function==row.function && pc==row.pc &&
                registerAddress==row.registerAddress &&
                possibleWrite==row.possibleWrite && widthBits==row.widthBits &&
                conditionalOrUncertain==row.conditionalOrUncertain &&
                java.util.Objects.equals(candidateRegister,row.candidateRegister) &&
                sources.equals(row.sources) &&
                java.util.Objects.equals(literalWord,row.literalWord) &&
                status==row.status;
        }
        @Override public int hashCode() {
            return java.util.Objects.hash(function,pc,registerAddress,
                candidateRegister,sources,possibleWrite,widthBits,literalWord,
                status,conditionalOrUncertain);
        }
        @Override public String toString() {
            return "Row[function="+function+", pc="+pc+
                ", registerAddress="+registerAddress+
                ", candidateRegister="+candidateRegister+
                ", sources="+sources+", possibleWrite="+possibleWrite+
                ", widthBits="+widthBits+", literalWord="+literalWord+
                ", status="+status+", conditionalOrUncertain="+
                conditionalOrUncertain+"]";
        }
    }

    public static final class Report {
        private final List<Row> rows;
        private final int rawSites;
        private final int duplicateSources;
        private final int unboundAliasStores;
        private final int conflicts;
        private final int uncertainWrites;
        private final Set<Long> functionsWithUnknownAlias;

        private Report(List<Row> rows,int rawSites,int duplicateSources,
                int unboundAliasStores,int conflicts,int uncertainWrites,
                Set<Long> functionsWithUnknownAlias) {
            if(rows==null || functionsWithUnknownAlias==null ||
                    rawSites<0 || duplicateSources<0 || unboundAliasStores<0 ||
                    conflicts<0 || uncertainWrites<0)
                throw new IllegalArgumentException("Invalid reconciled source report");
            for(Row row:rows)
                if(row==null)
                    throw new IllegalArgumentException("Null reconciled source row");
            this.rows=List.copyOf(rows);
            this.rawSites=rawSites;
            this.duplicateSources=duplicateSources;
            this.unboundAliasStores=unboundAliasStores;
            this.conflicts=conflicts;
            this.uncertainWrites=uncertainWrites;
            this.functionsWithUnknownAlias=Set.copyOf(functionsWithUnknownAlias);
        }

        public List<Row> rows(){ return rows; }
        public int rawSites(){ return rawSites; }
        public int duplicateSources(){ return duplicateSources; }
        public int unboundAliasStores(){ return unboundAliasStores; }
        public int conflicts(){ return conflicts; }
        public int uncertainWrites(){ return uncertainWrites; }
        public Set<Long> functionsWithUnknownAlias(){ return functionsWithUnknownAlias; }

        public String markdown(boolean selectedMc68332){
            StringBuilder out=new StringBuilder(
                "## Unified startup write evidence (Listing + CFG/P-code)\n\n")
                .append("- Raw source observations: ").append(rawSites)
                .append("; unique candidate function/PC/address sites: ")
                .append(rows.size()).append("; duplicate-source matches: ")
                .append(duplicateSources).append("; unresolved alias stores: ")
                .append(unboundAliasStores).append("; contradicting source sites: ")
                .append(conflicts).append("; unknown-width/value/conditional writes: ")
                .append(uncertainWrites).append(".\n")
                .append("- Each entry is **one static candidate instruction**, ")
                .append("not one executed write. A matching Listing and P-code ")
                .append("record must not be counted as two events.\n")
                .append("- Unknown-address aliases may affect ANY MMIO register; ")
                .append("do not interpret a missing exact address as no write.\n")
                .append("- Unknown widths, disagreeing literals or instruction ")
                .append("translations cannot establish a full-register value. ")
                .append("Exact byte literals are retained for source comparison only; ")
                .append("the RESET/startup configuration model still consumes only exact 16-bit words. ")
                .append("Function-local CFG reachability and RESET call "
                    + "graph are not hardware execution or write order.\n")
                .append("- SIMCR write-once MM latch and all simultaneous physical ")
                .append("CSBAR/CSOR/CSPAR states remain UNKNOWN.\n\n")
                .append("| Function | PC | Register candidate | Address | Sources | ")
                .append("Evidence | Word candidate | Uncertainty |\n")
                .append("|---|---|---|---|---|---|---|---|\n");
            int cap=Math.min(rows.size(),100);
            for(int i=0;i<cap;i++){
                Row r=rows.get(i);
                out.append("| ").append(hex(r.function())).append(" | ")
                    .append(hex(r.pc())).append(" | ")
                    .append(selectedMc68332?
                        HardwareStartupConfig.boundedRegisterLabel(r.candidateRegister()):
                        "UNVERIFIED_MCU_REGISTER")
                    .append(" | ").append(hex(r.registerAddress()))
                    .append(" | ").append(r.sources())
                    .append(" | ").append(r.status())
                    .append(" | ").append(r.status()==Status.FULL_BYTE_LITERAL_CANDIDATE?
                        String.format(Locale.ROOT,"0x%02X",r.literalWord()):
                        r.status()==Status.FULL_WORD_LITERAL_CANDIDATE?
                        String.format(Locale.ROOT,"0x%04X",r.literalWord()):"UNKNOWN")
                    .append(" | ").append(r.conditionalOrUncertain())
                    .append(" |\n");
            }
            if(cap<rows.size())out.append("- ").append(rows.size()-cap)
                .append(" more sites omitted by display cap.\n");
            return out.append("\n").toString();
        }

        @Override public boolean equals(Object other) {
            if(this==other)return true;
            if(!(other instanceof Report report))return false;
            return rawSites==report.rawSites &&
                duplicateSources==report.duplicateSources &&
                unboundAliasStores==report.unboundAliasStores &&
                conflicts==report.conflicts &&
                uncertainWrites==report.uncertainWrites &&
                rows.equals(report.rows) &&
                functionsWithUnknownAlias.equals(report.functionsWithUnknownAlias);
        }
        @Override public int hashCode() {
            return java.util.Objects.hash(rows,rawSites,duplicateSources,
                unboundAliasStores,conflicts,uncertainWrites,
                functionsWithUnknownAlias);
        }
        @Override public String toString() {
            return "Report[rows="+rows+", rawSites="+rawSites+
                ", duplicateSources="+duplicateSources+
                ", unboundAliasStores="+unboundAliasStores+
                ", conflicts="+conflicts+", uncertainWrites="+uncertainWrites+
                ", functionsWithUnknownAlias="+functionsWithUnknownAlias+"]";
        }
    }
    private static String hex(long a){
        return a<0?"UNKNOWN":String.format(Locale.ROOT,"0x%08X",a);
    }
    private record Identity(long function,long pc,long address){}
    private static final class Mutable {
        final Identity key;
        final EnumSet<Source> sources=EnumSet.noneOf(Source.class);
        String register;
        boolean write,uncertain,conflict,unknownValue;
        int width;
        Integer literal;
        Mutable(Observation o){
            key=new Identity(o.function(),o.pc(),o.registerAddress());
            register=o.candidateRegister();
        }
        void include(Observation o){
            if(!register.equals(o.candidateRegister()))conflict=true;
            sources.add(o.source());
            uncertain|=o.uncertain();
            if(!o.possibleWrite())return;
            if(!write){
                write=true;width=o.widthBits();literal=o.literalWord();
                unknownValue=literal==null;
            }else{
                if(width!=o.widthBits())conflict=true;
                if(literal!=null && o.literalWord()!=null &&
                        !literal.equals(o.literalWord()))conflict=true;
                if(o.literalWord()==null)unknownValue=true;
                if(literal==null)literal=o.literalWord();
            }
        }
    }
    public static Report reconcile(List<Observation> observations){
        if(observations==null)throw new IllegalArgumentException("Null source set");
        if(observations.size()>MAX_SOURCE_OBSERVATIONS)
            throw new IllegalArgumentException(
                "Oversized Listing/CFG source inventory: completeness unknown");
        Map<Identity,Mutable> grouped=new LinkedHashMap<>();
        int raw=0,duplicates=0,unbound=0;
        Set<Long> aliasFunctions=new LinkedHashSet<>();
        for(Observation o:observations){
            if(o==null)throw new IllegalArgumentException("Null source observation");
            raw++;
            if(o.registerAddress()<0){
                if(o.possibleWrite()){
                    unbound++;
                    aliasFunctions.add(o.function());
                }
                continue; // never invent a target address for unknown alias
            }
            Identity key=new Identity(o.function(),o.pc(),o.registerAddress());
            Mutable g=grouped.get(key);
            if(g==null){
                g=new Mutable(o);grouped.put(key,g);
            }else duplicates++;
            g.include(o);
        }
        int conflicts=0,unknownWrites=0;
        List<Row> rows=new ArrayList<>();
        for(Mutable g:grouped.values()){
            Status status=g.conflict?Status.CONFLICTING_EVIDENCE:
                !g.write?Status.REFERENCE_ONLY:
                g.unknownValue || g.literal==null?
                    Status.UNKNOWN_VALUE_OR_WIDTH:
                g.width==8?Status.FULL_BYTE_LITERAL_CANDIDATE:
                g.width==16?Status.FULL_WORD_LITERAL_CANDIDATE:
                    Status.UNKNOWN_VALUE_OR_WIDTH;
            if(g.conflict)conflicts++;
            boolean exactLiteral=status==Status.FULL_BYTE_LITERAL_CANDIDATE ||
                status==Status.FULL_WORD_LITERAL_CANDIDATE;
            if(g.write && (!exactLiteral || g.uncertain))
                unknownWrites++;
            rows.add(new Row(g.key.function(),g.key.pc(),g.key.address(),g.register,
                g.sources,g.write,g.width,
                exactLiteral?g.literal:null,
                status,g.uncertain || status==Status.CONFLICTING_EVIDENCE));
        }
        rows.sort(Comparator.comparingLong(Row::function)
            .thenComparingLong(Row::pc).thenComparingLong(Row::registerAddress));
        return new Report(rows,raw,duplicates,unbound,conflicts,
            unknownWrites,aliasFunctions);
    }
}
