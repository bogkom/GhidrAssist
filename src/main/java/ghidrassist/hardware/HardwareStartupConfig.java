package ghidrassist.hardware;

import java.util.*;

/**
 * GA-01/02/03: function-scoped *static* MMIO write alternatives.
 * Addresses, graph reachability and source order DO NOT establish
 * execution, write-once latch state, or physical chip-select wiring.
 */
public final class HardwareStartupConfig {
    private HardwareStartupConfig() {}
    public static final int MAX_SOURCE_SITES=200000;
    public static final int MAX_DISPLAYED_LITERAL_WORDS=16;
    private static final int MAX_DISPLAYED_LABEL_CODEPOINTS=64;

    /**
     * Source names stay intact in immutable evidence records. Only the
     * Markdown presentation is bounded and encoded: no newlines, table
     * separators, HTML or bidirectional controls can forge an MCU claim.
     */
    static String boundedRegisterLabel(String source) {
        if(source==null || source.isBlank())return "UNKNOWN";
        StringBuilder safe=new StringBuilder();
        int offset=0,points=0;
        while(offset<source.length() && points<MAX_DISPLAYED_LABEL_CODEPOINTS) {
            int cp=source.codePointAt(offset);
            if((cp>='A' && cp<='Z') || (cp>='a' && cp<='z') ||
                    (cp>='0' && cp<='9') || cp=='_')
                safe.appendCodePoint(cp);
            else safe.append(String.format(Locale.ROOT,"[U+%04X]",cp));
            offset+=Character.charCount(cp);
            points++;
        }
        if(offset<source.length())safe.append("[ABBREVIATED LABEL]");
        return safe.toString();
    }
    public record Site(long function,long pc,String register,boolean write,
                       Integer word,boolean uncertain) {
        // Preserve all existing five-field synthetic callers.
        public Site(long function,long pc,String register,boolean write,Integer word) {
            this(function,pc,register,write,word,false);
        }
    }
    public enum Path { STATIC_RESET_CALL_CANDIDATE, OUTSIDE_OR_UNRESOLVED }
    public enum Alternatives { REFERENCE_ONLY, UNKNOWN_WRITE_VALUE,
        ONE_LITERAL_CANDIDATE, MULTIPLE_LITERAL_ALTERNATIVES }
    public static final class Group {
        private final long function;
        private final String register;
        private final Path path;
        private final Alternatives alternatives;
        private final int writes;
        private final int unknownWrites;
        private final List<Integer> possibleWords;
        private final Integer simcrMmCandidate;

        private Group(long function,String register,Path path,
                Alternatives alternatives,int writes,int unknownWrites,
                List<Integer> possibleWords,Integer simcrMmCandidate) {
            if(function<0 || register==null || register.isBlank() ||
                    path==null || alternatives==null ||
                    writes<0 || unknownWrites<0 || unknownWrites>writes ||
                    possibleWords==null ||
                    possibleWords.stream().anyMatch(word->
                        word==null || word<0 || word>0xffff) ||
                    simcrMmCandidate!=null &&
                        simcrMmCandidate!=0 && simcrMmCandidate!=1)
                throw new IllegalArgumentException("Invalid startup evidence group");
            this.function=function;
            this.register=register;
            this.path=path;
            this.alternatives=alternatives;
            this.writes=writes;
            this.unknownWrites=unknownWrites;
            this.possibleWords=List.copyOf(possibleWords);
            this.simcrMmCandidate=simcrMmCandidate;
        }

        public long function(){ return function; }
        public String register(){ return register; }
        public Path path(){ return path; }
        public Alternatives alternatives(){ return alternatives; }
        public int writes(){ return writes; }
        public int unknownWrites(){ return unknownWrites; }
        public List<Integer> possibleWords(){ return possibleWords; }
        public Integer simcrMmCandidate(){ return simcrMmCandidate; }

        @Override public boolean equals(Object other) {
            if(this==other)return true;
            if(!(other instanceof Group group))return false;
            return function==group.function && writes==group.writes &&
                unknownWrites==group.unknownWrites &&
                java.util.Objects.equals(register,group.register) &&
                path==group.path && alternatives==group.alternatives &&
                possibleWords.equals(group.possibleWords) &&
                java.util.Objects.equals(simcrMmCandidate,group.simcrMmCandidate);
        }

        @Override public int hashCode() {
            return java.util.Objects.hash(function,register,path,alternatives,
                writes,unknownWrites,possibleWords,simcrMmCandidate);
        }

        @Override public String toString() {
            return "Group[function="+function+", register="+register+
                ", path="+path+", alternatives="+alternatives+
                ", writes="+writes+", unknownWrites="+unknownWrites+
                ", possibleWords="+possibleWords+
                ", simcrMmCandidate="+simcrMmCandidate+"]";
        }
    }
    public static final class Result {
        private final boolean mc68332Selected;
        private final boolean resetRootRecognized;
        private final boolean callGraphIncomplete;
        private final int sites;
        private final int writes;
        private final int unknownWrites;
        private final List<Group> groups;

        private Result(boolean mc68332Selected,boolean resetRootRecognized,
                boolean callGraphIncomplete,int sites,int writes,int unknownWrites,
                List<Group> groups) {
            if(sites<0 || writes<0 || unknownWrites<0 ||
                    writes>sites || unknownWrites>writes || groups==null)
                throw new IllegalArgumentException("Invalid startup evidence result");
            for(Group group:groups)
                if(group==null)
                    throw new IllegalArgumentException("Null startup evidence group");
            this.mc68332Selected=mc68332Selected;
            this.resetRootRecognized=resetRootRecognized;
            this.callGraphIncomplete=callGraphIncomplete;
            this.sites=sites;
            this.writes=writes;
            this.unknownWrites=unknownWrites;
            this.groups=List.copyOf(groups);
        }

        public boolean mc68332Selected(){ return mc68332Selected; }
        public boolean resetRootRecognized(){ return resetRootRecognized; }
        public boolean callGraphIncomplete(){ return callGraphIncomplete; }
        public int sites(){ return sites; }
        public int writes(){ return writes; }
        public int unknownWrites(){ return unknownWrites; }
        public List<Group> groups(){ return groups; }

        public String markdown(){
            StringBuilder out=new StringBuilder(
                "## RESET-relative initialization alternatives (GA-01/02/03)\n\n")
                .append("- Manual MCU profile selected: ").append(mc68332Selected)
                .append("; reset-root function recognized: ").append(resetRootRecognized)
                .append("; direct-call graph incomplete: ").append(callGraphIncomplete)
                .append("; register sites: ").append(sites)
                .append("; write candidates: ").append(writes)
                .append("; unknown or path-uncertain write candidates: ").append(unknownWrites).append(".\n")
                .append("- **STATIC POSSIBILITY, NOT EXECUTION:** possible direct-call ")
                .append("reachability does not establish feasible paths; other functions ")
                .append("are OUTSIDE_OR_UNRESOLVED, not proven unreachable.\n")
                .append("- **SIMCR/MM write-once caveat:** the first source address ")
                .append("is NOT the first executed write or the latched hardware value.\n")
                .append("- **CSBAR/CSOR/CSPAR caveat:** co-located source writes ")
                .append("are alternatives, NOT one simultaneous active CS map. ")
                .append("No cross-function register state is combined.\n\n")
                .append("| Function | Register | RESET scope | Write evidence | ")
                .append("Literal alternatives | Unknown writes | MM literal |\n")
                .append("|---|---|---|---|---|---|---|\n");
            int shown=Math.min(groups.size(),100);
            for(int i=0;i<shown;i++){
                Group g=groups.get(i);
                out.append("| ").append(String.format(Locale.ROOT,"0x%08X",g.function()))
                    .append(" | ").append(mc68332Selected?
                        boundedRegisterLabel(g.register()):"UNVERIFIED_MCU_REGISTER")
                    .append(" | ").append(g.path())
                    .append(" | ").append(g.alternatives()).append(" | ");
                if(g.possibleWords().isEmpty())out.append("UNKNOWN");
                int shownWords=Math.min(g.possibleWords().size(),
                    MAX_DISPLAYED_LITERAL_WORDS);
                for(int j=0;j<shownWords;j++){
                    if(j>0)out.append(", ");
                    out.append(String.format(Locale.ROOT,"0x%04X",
                        g.possibleWords().get(j)));
                }
                if(shownWords<g.possibleWords().size())
                    out.append(" [").append(g.possibleWords().size()-shownWords)
                        .append(" MORE LITERAL ALTERNATIVES OMITTED]");
                out.append(" | ").append(g.unknownWrites()).append(" | ")
                    .append(!mc68332Selected || g.simcrMmCandidate()==null?
                        "UNKNOWN":g.simcrMmCandidate()+" (literal only)")
                    .append(" |\n");
            }
            if(shown<groups.size())out.append("- Bounded display: ")
                .append(groups.size()-shown).append(" groups omitted.\n");
            return out.append("\n").toString();
        }

        @Override public boolean equals(Object other) {
            if(this==other)return true;
            if(!(other instanceof Result result))return false;
            return mc68332Selected==result.mc68332Selected &&
                resetRootRecognized==result.resetRootRecognized &&
                callGraphIncomplete==result.callGraphIncomplete &&
                sites==result.sites && writes==result.writes &&
                unknownWrites==result.unknownWrites &&
                groups.equals(result.groups);
        }

        @Override public int hashCode() {
            return java.util.Objects.hash(mc68332Selected,resetRootRecognized,
                callGraphIncomplete,sites,writes,unknownWrites,groups);
        }

        @Override public String toString() {
            return "Result[mc68332Selected="+mc68332Selected+
                ", resetRootRecognized="+resetRootRecognized+
                ", callGraphIncomplete="+callGraphIncomplete+
                ", sites="+sites+", writes="+writes+
                ", unknownWrites="+unknownWrites+", groups="+groups+"]";
        }
    }
    private static final class Grouping {
        final long fn;final String reg;final Path path;
        final Set<Integer> words=new TreeSet<>();
        int writes,unknown;
        Grouping(long fn,String reg,Path path){this.fn=fn;this.reg=reg;this.path=path;}
    }
    public static Result analyze(boolean device,boolean rootRecognized,
        Set<Long> directCallCandidateFunctions,boolean graphIncomplete,
        List<Site> sourceSites){
        if(directCallCandidateFunctions==null || sourceSites==null)
            throw new IllegalArgumentException("Missing graph/inventory evidence");
        if(sourceSites.size()>MAX_SOURCE_SITES)
            throw new IllegalArgumentException(
                "Oversized startup source inventory: completeness unknown");
        Map<String,Grouping> grouped=new TreeMap<>();
        int sites=0,writes=0,unknown=0;
        for(Site s:sourceSites){
            if(s==null || s.function()<0 || s.pc()<0 ||
                    s.register()==null || s.register().isBlank())
                throw new IllegalArgumentException(
                    "Malformed startup source site: cannot silently omit evidence");
            sites++;
            Path path=rootRecognized &&
                directCallCandidateFunctions.contains(s.function())?
                Path.STATIC_RESET_CALL_CANDIDATE:Path.OUTSIDE_OR_UNRESOLVED;
            String key=String.format(Locale.ROOT,"%016X/%s",s.function(),s.register());
            Grouping group=grouped.computeIfAbsent(key,
                k->new Grouping(s.function(),s.register(),path));
            if(!s.write())continue;
            writes++;group.writes++;
            if(s.word()==null || s.word()<0 || s.word()>0xffff ||
                    s.uncertain()){
                unknown++;group.unknown++;
            }
            // The literal is still a source candidate even when a call,
            // alias or unknown-width write prevents safe interpretation.
            if(s.word()!=null && s.word()>=0 && s.word()<=0xffff)
                group.words.add(s.word());
        }
        List<Group> results=new ArrayList<>();
        for(Grouping g:grouped.values()){
            List<Integer> words=List.copyOf(g.words);
            Alternatives a=g.writes==0?Alternatives.REFERENCE_ONLY:
                g.unknown>0?Alternatives.UNKNOWN_WRITE_VALUE:
                words.size()==1?Alternatives.ONE_LITERAL_CANDIDATE:
                Alternatives.MULTIPLE_LITERAL_ALTERNATIVES;
            Integer mm=device && g.reg.equals("SIMCR") && g.unknown==0 &&
                words.size()==1?((words.get(0)&0x40)!=0?1:0):null;
            results.add(new Group(g.fn,g.reg,g.path,a,g.writes,g.unknown,words,mm));
        }
        return new Result(device,rootRecognized,graphIncomplete,
            sites,writes,unknown,results);
    }
}
