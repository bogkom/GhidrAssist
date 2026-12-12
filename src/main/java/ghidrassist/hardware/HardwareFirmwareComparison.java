package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * GA-14 read-only comparison of two detached, source-provenanced MC68332
 * hardware-analysis snapshots.
 *
 * <p>This class deliberately compares static source evidence, not execution.
 * A changed literal is a changed candidate word in analyzed source. It is not
 * proof that either write executes, that SIMCR/MM latched, that VBR is active,
 * or that an external chip-select window exists in hardware.</p>
 *
 * <p>Function/instruction addresses are retained as provenance but are not
 * used to align two firmware images. Code can relocate between versions. The
 * semantic comparison key is the documented MCU register plus candidate MMIO
 * address. Function correspondence belongs to Ghidra Version Tracking and
 * must not silently become hardware truth.</p>
 */
public final class HardwareFirmwareComparison {
    private HardwareFirmwareComparison() {}

    public static final String MC68332_LANGUAGE="68000:BE:32:CPU32";
    public static final int MAX_REGISTER_OBSERVATIONS=200_000;
    public static final int MAX_VBR_OBSERVATIONS=64;
    public static final int MAX_DELTA_ROWS=256;
    private static final long MCU_MAX=0x00ff_ffffL;
    private static final int MAX_TEXT=1024;
    private static final int MAX_REGISTER_NAME=64;

    public enum Kind {
        CHIP_SELECT_WORD,
        CHIP_SELECT_WINDOW,
        PERIPHERAL_REGISTER,
        UNMODELED_REGISTER_SOURCE,
        VBR_BASE,
        SOURCE_INVENTORY_STATUS
    }

    /**
     * EXACT_CANDIDATE_CHANGE means both bounded inventories are complete,
     * each side has exactly one non-uncertain source literal, and the original
     * executable SHA-256 values differ. It still does not mean that the write
     * executes or represents active hardware state. Two snapshots of the same
     * original executable can differ because their Ghidra analysis state
     * differs, so same-SHA evidence is never classified as an exact firmware
     * candidate change.
     */
    public enum State {
        EXACT_CANDIDATE_CHANGE,
        AMBIGUOUS_SOURCE_CHANGE,
        SOURCE_ONLY_LEFT,
        SOURCE_ONLY_RIGHT,
        UNKNOWN_DUE_TO_INCOMPLETE_SOURCE
    }

    public record RegisterObservation(long function,long pc,String register,
            long address,Integer literalWord,boolean write,boolean uncertain) {
        public RegisterObservation {
            register=checkedRegister(register);
            if(function<0 || function>MCU_MAX || pc<function || pc>MCU_MAX ||
                    (function&1)!=0 || (pc&1)!=0 ||
                    address<0 || address>MCU_MAX ||
                    literalWord!=null && (literalWord<0 || literalWord>0xffff) ||
                    !write && literalWord!=null)
                throw new IllegalArgumentException("Invalid MC68332 register observation");
        }
    }

    public record VbrObservation(long function,long pc,Long tableBase,
            boolean uncertain) {
        public VbrObservation {
            if(function<0 || function>MCU_MAX || pc<function || pc>MCU_MAX ||
                    (function&1)!=0 || (pc&1)!=0 ||
                    tableBase!=null && (tableBase<0 || tableBase>MCU_MAX) ||
                    tableBase==null && !uncertain)
                throw new IllegalArgumentException("Invalid MC68332 VBR observation");
        }
    }

    public record ChipSelectContext(long function,long pc,long simBase,
            Map<String,Integer> words,int candidateContexts,
            boolean uncertain) {
        public ChipSelectContext {
            if(function<0 || function>MCU_MAX || pc<function || pc>MCU_MAX ||
                    (function&1)!=0 || (pc&1)!=0 ||
                    (simBase!=0x7ff000L && simBase!=0xfff000L) ||
                    words==null || words.size()>32 ||
                    candidateContexts<1 ||
                    candidateContexts>ChipSelectTable.MAX_CONTEXT_SNAPSHOTS)
                throw new IllegalArgumentException(
                    "Invalid chip-select comparison context");
            for(var e:words.entrySet())
                if(e.getKey()==null ||
                        !e.getKey().matches(
                            "CS(?:PAR[01]|BAR(?:BT|10|[0-9])|OR(?:BT|10|[0-9]))") ||
                        e.getValue()==null || e.getValue()<0 ||
                        e.getValue()>0xffff)
                    throw new IllegalArgumentException(
                        "Invalid chip-select comparison word");
            words=Map.copyOf(words);
        }

        public boolean singleContextExactCandidate() {
            return candidateContexts==1 && !uncertain;
        }
    }

    /**
     * Detached evidence snapshot. executableSha256 is Ghidra's original
     * executable SHA metadata, not a hash of the current edited Program DB.
     *
     * <p>The receipt is publicly readable but intentionally not publicly
     * constructible. It can only be sealed by the hardware snapshot factory
     * or canonical transport decoder inside this package.</p>
     */
    public static final class Snapshot {
        private final String programPath;
        private final String executableSha256;
        private final String language;
        private final String profile;
        private final long modificationNumber;
        private final List<RegisterObservation> registers;
        private final boolean registerInventoryComplete;
        private final long omittedRegisterObservations;
        private final List<VbrObservation> vbr;
        private final boolean vbrInventoryComplete;
        private final long omittedVbrObservations;
        private final List<ChipSelectContext> chipSelectContexts;
        private final boolean chipSelectInventoryComplete;
        private final long omittedChipSelectContexts;

        private Snapshot(String programPath,String executableSha256,
                String language,String profile,long modificationNumber,
                List<RegisterObservation> registers,
                boolean registerInventoryComplete,long omittedRegisterObservations,
                List<VbrObservation> vbr,
                boolean vbrInventoryComplete,long omittedVbrObservations,
                List<ChipSelectContext> chipSelectContexts,
                boolean chipSelectInventoryComplete,long omittedChipSelectContexts) {
            this.programPath=checkedText(programPath,"program path");
            this.executableSha256=checkedSha(executableSha256);
            this.language=checkedText(language,"language");
            if(!"MC68332".equals(profile))
                throw new IllegalArgumentException(
                    "Firmware comparison requires explicit MC68332 profile");
            if(!MC68332_LANGUAGE.equals(this.language))
                throw new IllegalArgumentException(
                    "MC68332 firmware snapshot requires canonical CPU32 language");
            if(modificationNumber<0 || omittedRegisterObservations<0 ||
                    omittedVbrObservations<0 || omittedChipSelectContexts<0)
                throw new IllegalArgumentException("Invalid snapshot counters");
            if(registerInventoryComplete && omittedRegisterObservations!=0 ||
                    vbrInventoryComplete && omittedVbrObservations!=0 ||
                    chipSelectInventoryComplete && omittedChipSelectContexts!=0)
                throw new IllegalArgumentException(
                    "Complete inventory cannot have omitted observations");
            if(registers==null || registers.size()>MAX_REGISTER_OBSERVATIONS ||
                    vbr==null || vbr.size()>MAX_VBR_OBSERVATIONS ||
                    chipSelectContexts==null ||
                    chipSelectContexts.size()>
                        HardwareChipSelectSourceEvidence.MAX_SOURCES)
                throw new IllegalArgumentException("Unbounded comparison snapshot");
            List<RegisterObservation> canonicalRegisters=canonicalRegisters(registers);
            validateKnownMc68332Registers(canonicalRegisters);
            this.registers=canonicalRegisters;
            this.vbr=canonicalVbr(vbr);
            this.chipSelectContexts=canonicalChipSelectContexts(chipSelectContexts);
            this.profile=profile;
            this.modificationNumber=modificationNumber;
            this.registerInventoryComplete=registerInventoryComplete;
            this.omittedRegisterObservations=omittedRegisterObservations;
            this.vbrInventoryComplete=vbrInventoryComplete;
            this.omittedVbrObservations=omittedVbrObservations;
            this.chipSelectInventoryComplete=chipSelectInventoryComplete;
            this.omittedChipSelectContexts=omittedChipSelectContexts;
        }

        public String programPath() { return programPath; }
        public String executableSha256() { return executableSha256; }
        public String language() { return language; }
        public String profile() { return profile; }
        public long modificationNumber() { return modificationNumber; }
        public List<RegisterObservation> registers() { return registers; }
        public boolean registerInventoryComplete() {
            return registerInventoryComplete;
        }
        public long omittedRegisterObservations() {
            return omittedRegisterObservations;
        }
        public List<VbrObservation> vbr() { return vbr; }
        public boolean vbrInventoryComplete() { return vbrInventoryComplete; }
        public long omittedVbrObservations() { return omittedVbrObservations; }
        public List<ChipSelectContext> chipSelectContexts() {
            return chipSelectContexts;
        }
        public boolean chipSelectInventoryComplete() {
            return chipSelectInventoryComplete;
        }
        public long omittedChipSelectContexts() {
            return omittedChipSelectContexts;
        }

        /**
         * Exact detached-receipt equality, including transport-visible Program
         * identity and analysis revision. This is intentionally stricter than
         * compare(...), which ignores source relocation/path metadata when
         * deciding whether hardware evidence changed.
         */
        @Override public boolean equals(Object other) {
            if(this==other)return true;
            if(!(other instanceof Snapshot snapshot))return false;
            return modificationNumber==snapshot.modificationNumber &&
                registerInventoryComplete==snapshot.registerInventoryComplete &&
                omittedRegisterObservations==snapshot.omittedRegisterObservations &&
                vbrInventoryComplete==snapshot.vbrInventoryComplete &&
                omittedVbrObservations==snapshot.omittedVbrObservations &&
                chipSelectInventoryComplete==snapshot.chipSelectInventoryComplete &&
                omittedChipSelectContexts==snapshot.omittedChipSelectContexts &&
                programPath.equals(snapshot.programPath) &&
                executableSha256.equals(snapshot.executableSha256) &&
                language.equals(snapshot.language) &&
                profile.equals(snapshot.profile) &&
                registers.equals(snapshot.registers) &&
                vbr.equals(snapshot.vbr) &&
                chipSelectContexts.equals(snapshot.chipSelectContexts);
        }

        @Override public int hashCode() {
            return Objects.hash(programPath,executableSha256,language,profile,
                modificationNumber,registers,registerInventoryComplete,
                omittedRegisterObservations,vbr,vbrInventoryComplete,
                omittedVbrObservations,chipSelectContexts,
                chipSelectInventoryComplete,omittedChipSelectContexts);
        }
    }

    static Snapshot snapshot(String programPath,String executableSha256,
            String language,String profile,long modificationNumber,
            List<RegisterObservation> registers,
            boolean registerInventoryComplete,long omittedRegisterObservations,
            List<VbrObservation> vbr,
            boolean vbrInventoryComplete,long omittedVbrObservations,
            List<ChipSelectContext> chipSelectContexts,
            boolean chipSelectInventoryComplete,long omittedChipSelectContexts) {
        return new Snapshot(programPath,executableSha256,language,profile,
            modificationNumber,registers,registerInventoryComplete,
            omittedRegisterObservations,vbr,vbrInventoryComplete,
            omittedVbrObservations,chipSelectContexts,
            chipSelectInventoryComplete,omittedChipSelectContexts);
    }

    static Snapshot snapshot(String programPath,String executableSha256,
            String language,String profile,long modificationNumber,
            List<RegisterObservation> registers,
            boolean registerInventoryComplete,long omittedRegisterObservations,
            List<VbrObservation> vbr,
            boolean vbrInventoryComplete,long omittedVbrObservations) {
        return snapshot(programPath,executableSha256,language,profile,
            modificationNumber,registers,registerInventoryComplete,
            omittedRegisterObservations,vbr,vbrInventoryComplete,
            omittedVbrObservations,List.of(),false,0);
    }

    public record Delta(Kind kind,String identity,String leftEvidence,
            String rightEvidence,State state,int leftSources,int rightSources) {
        public Delta {
            if(kind==null || state==null)
                throw new IllegalArgumentException("Missing delta classification");
            identity=checkedText(identity,"delta identity");
            leftEvidence=checkedText(leftEvidence,"left evidence");
            rightEvidence=checkedText(rightEvidence,"right evidence");
            if(leftSources<0 || rightSources<0)
                throw new IllegalArgumentException("Invalid source counts");
            boolean sourceCountsMatchState=switch(state) {
                case EXACT_CANDIDATE_CHANGE, AMBIGUOUS_SOURCE_CHANGE ->
                    leftSources>0 && rightSources>0;
                case SOURCE_ONLY_LEFT -> leftSources>0 && rightSources==0;
                case SOURCE_ONLY_RIGHT -> leftSources==0 && rightSources>0;
                case UNKNOWN_DUE_TO_INCOMPLETE_SOURCE -> true;
            };
            if(!sourceCountsMatchState)
                throw new IllegalArgumentException(
                    "Delta source counts contradict classification");
            if(kind==Kind.SOURCE_INVENTORY_STATUS &&
                    (state!=State.UNKNOWN_DUE_TO_INCOMPLETE_SOURCE ||
                     !"REGISTER_SOURCE_INVENTORY".equals(identity)))
                throw new IllegalArgumentException(
                    "Invalid source-inventory status delta");
            if(kind==Kind.UNMODELED_REGISTER_SOURCE &&
                    state==State.EXACT_CANDIDATE_CHANGE)
                throw new IllegalArgumentException(
                    "Unmodeled register source cannot be an exact candidate change");
        }
    }

    public static final class Report {
        private final Snapshot left;
        private final Snapshot right;
        private final boolean sameOriginalExecutableSha;
        private final int exactCandidateChanges;
        private final int ambiguousChanges;
        private final int leftOnly;
        private final int rightOnly;
        private final int incompleteSourceChanges;
        private final int omittedDeltas;
        private final List<Delta> deltas;

        private Report(Snapshot left,Snapshot right,
                boolean sameOriginalExecutableSha,
                int exactCandidateChanges,int ambiguousChanges,
                int leftOnly,int rightOnly,int incompleteSourceChanges,
                int omittedDeltas,List<Delta> deltas) {
            this.left=Objects.requireNonNull(left,"left");
            this.right=Objects.requireNonNull(right,"right");
            if(exactCandidateChanges<0 || ambiguousChanges<0 || leftOnly<0 ||
                    rightOnly<0 || incompleteSourceChanges<0 || omittedDeltas<0 ||
                    deltas==null || deltas.size()>MAX_DELTA_ROWS)
                throw new IllegalArgumentException("Invalid comparison report");
            this.exactCandidateChanges=exactCandidateChanges;
            this.ambiguousChanges=ambiguousChanges;
            this.leftOnly=leftOnly;
            this.rightOnly=rightOnly;
            this.incompleteSourceChanges=incompleteSourceChanges;
            this.omittedDeltas=omittedDeltas;
            this.deltas=List.copyOf(deltas);
            this.sameOriginalExecutableSha=sameOriginalExecutableSha;

            int exact=0,ambiguous=0,lonly=0,ronly=0,incomplete=0;
            for(Delta d:this.deltas) {
                switch(d.state()) {
                    case EXACT_CANDIDATE_CHANGE -> exact++;
                    case AMBIGUOUS_SOURCE_CHANGE -> ambiguous++;
                    case SOURCE_ONLY_LEFT -> lonly++;
                    case SOURCE_ONLY_RIGHT -> ronly++;
                    case UNKNOWN_DUE_TO_INCOMPLETE_SOURCE -> incomplete++;
                }
            }
            long total=(long)exactCandidateChanges+ambiguousChanges+
                leftOnly+rightOnly+incompleteSourceChanges;
            if(exact>exactCandidateChanges || ambiguous>ambiguousChanges ||
                    lonly>leftOnly || ronly>rightOnly ||
                    incomplete>incompleteSourceChanges ||
                    total!=this.deltas.size()+omittedDeltas ||
                    omittedDeltas>0 && this.deltas.size()!=MAX_DELTA_ROWS ||
                    sameOriginalExecutableSha!=
                        left.executableSha256().equals(right.executableSha256()))
                throw new IllegalArgumentException(
                    "Contradictory comparison report receipt");
        }

        public Snapshot left() { return left; }
        public Snapshot right() { return right; }
        public boolean sameOriginalExecutableSha() {
            return sameOriginalExecutableSha;
        }
        public int exactCandidateChanges() { return exactCandidateChanges; }
        public int ambiguousChanges() { return ambiguousChanges; }
        public int leftOnly() { return leftOnly; }
        public int rightOnly() { return rightOnly; }
        public int incompleteSourceChanges() { return incompleteSourceChanges; }
        public int omittedDeltas() { return omittedDeltas; }
        public List<Delta> deltas() { return deltas; }

        @Override public boolean equals(Object other) {
            if(this==other)return true;
            if(!(other instanceof Report report))return false;
            return sameOriginalExecutableSha==report.sameOriginalExecutableSha &&
                exactCandidateChanges==report.exactCandidateChanges &&
                ambiguousChanges==report.ambiguousChanges &&
                leftOnly==report.leftOnly && rightOnly==report.rightOnly &&
                incompleteSourceChanges==report.incompleteSourceChanges &&
                omittedDeltas==report.omittedDeltas &&
                left.equals(report.left) && right.equals(report.right) &&
                deltas.equals(report.deltas);
        }

        @Override public int hashCode() {
            return Objects.hash(left,right,sameOriginalExecutableSha,
                exactCandidateChanges,ambiguousChanges,leftOnly,rightOnly,
                incompleteSourceChanges,omittedDeltas,deltas);
        }

        @Override public String toString() {
            return "Report[left="+left+", right="+right+
                ", sameOriginalExecutableSha="+sameOriginalExecutableSha+
                ", exactCandidateChanges="+exactCandidateChanges+
                ", ambiguousChanges="+ambiguousChanges+
                ", leftOnly="+leftOnly+", rightOnly="+rightOnly+
                ", incompleteSourceChanges="+incompleteSourceChanges+
                ", omittedDeltas="+omittedDeltas+", deltas="+deltas+"]";
        }

        public boolean evidenceChanged() {
            return exactCandidateChanges+ambiguousChanges+leftOnly+rightOnly+
                incompleteSourceChanges>0;
        }

        public String render() {
            StringBuilder b=new StringBuilder();
            b.append("# GA-14 static firmware-configuration source diff\n\n")
             .append("- Left: ").append(left.programPath()).append("; original import SHA-256 ")
             .append(left.executableSha256()).append("; Program revision ")
             .append(left.modificationNumber()).append(".\n")
             .append("- Right: ").append(right.programPath()).append("; original import SHA-256 ")
             .append(right.executableSha256()).append("; Program revision ")
             .append(right.modificationNumber()).append(".\n")
             .append("- Same original import SHA-256: ").append(sameOriginalExecutableSha)
             .append(". The SHA is import metadata, not a digest of edited Ghidra project state. ")
             .append(sameOriginalExecutableSha?
                 "Because both snapshots refer to the same original executable, any otherwise-exact "+
                 "source difference is classified as ambiguous analysis divergence, never an exact "+
                 "firmware candidate change; source-only and incomplete-source states keep their "+
                 "more specific classifications.\n":
                 "Distinct original executable hashes permit exact candidate classification only "+
                 "when every source-quality fence also passes.\n")
             .append("- Register source inventory complete: left=")
             .append(left.registerInventoryComplete()).append(", right=")
             .append(right.registerInventoryComplete()).append("; omitted=")
             .append(left.omittedRegisterObservations()).append("/")
             .append(right.omittedRegisterObservations()).append(".\n")
             .append("- VBR source inventory complete: left=")
             .append(left.vbrInventoryComplete()).append(", right=")
             .append(right.vbrInventoryComplete()).append("; omitted=")
             .append(left.omittedVbrObservations()).append("/")
             .append(right.omittedVbrObservations()).append(".\n")
             .append("- Candidate deltas: exact=").append(exactCandidateChanges)
             .append(", ambiguous=").append(ambiguousChanges)
             .append(", left-only=").append(leftOnly)
             .append(", right-only=").append(rightOnly)
             .append(", incomplete-source=").append(incompleteSourceChanges)
             .append(", omitted from display=").append(omittedDeltas).append(".\n\n")
             .append("**STATIC SOURCE EVIDENCE ONLY.** Exact means an exact candidate literal under ")
             .append("complete bounded evidence, not executed configuration. No active SIMCR/MM, ")
             .append("VBR/ISR, physical chip-select map, external wiring or Apply authority is inferred.\n\n")
             .append("| Kind | Register / candidate | Left | Right | Classification | Sources L/R |\n")
             .append("|---|---|---|---|---|---|\n");
            for(Delta d:deltas)
                b.append("| ").append(d.kind())
                 .append(" | ").append(d.identity()).append(" | ")
                 .append(d.leftEvidence()).append(" | ")
                 .append(d.rightEvidence()).append(" | ")
                 .append(d.state()).append(" | ")
                 .append(d.leftSources()).append("/").append(d.rightSources())
                 .append(" |\n");
            if(deltas.isEmpty())
                b.append("| — | — | no candidate configuration delta | no candidate configuration delta | — | 0/0 |\n");
            if(omittedDeltas>0)
                b.append("\n- **BOUNDED DISPLAY:** ").append(omittedDeltas)
                 .append(" additional delta row(s) omitted; absence from this table is not equality.\n");
            return b.toString();
        }
    }

    private record RegisterKey(String register,long address,boolean modeled)
            implements Comparable<RegisterKey> {
        @Override public int compareTo(RegisterKey other) {
            int byName=register.compareTo(other.register);
            if(byName!=0)return byName;
            int byModeled=Boolean.compare(modeled,other.modeled);
            return byModeled!=0?byModeled:
                Long.compareUnsigned(address,other.address);
        }
        String identity() {
            return modeled?register+"@MC68332_MM_ALIAS":
                register+"@"+hex(address,6);
        }
        Kind kind(boolean modeledMc68332Register) {
            if(!modeledMc68332Register)
                return Kind.UNMODELED_REGISTER_SOURCE;
            return register.matches("CS(?:PAR[01]|BAR(?:BT|10|[0-9])|OR(?:BT|10|[0-9]))") ?
                Kind.CHIP_SELECT_WORD:Kind.PERIPHERAL_REGISTER;
        }
    }

    private static final class RegisterEvidence {
        final boolean modeledMc68332Register;
        final TreeSet<Integer> words=new TreeSet<>();
        final TreeSet<Long> addresses=new TreeSet<>(Long::compareUnsigned);
        final TreeMap<Integer,Integer> literalSources=new TreeMap<>();
        final TreeMap<Integer,Integer> uncertainLiteralSources=new TreeMap<>();
        int sources,writes,uncertainSources;
        int references,uncertainReferences;
        int unknownWrites,uncertainUnknownWrites;
        boolean unknown;
        RegisterEvidence(boolean modeledMc68332Register) {
            this.modeledMc68332Register=modeledMc68332Register;
        }
        void add(RegisterObservation o) {
            sources++;
            if(o.uncertain())uncertainSources++;
            addresses.add(o.address());
            if(!o.write()) {
                references++;
                if(o.uncertain())uncertainReferences++;
                unknown=true;
                return;
            }
            writes++;
            if(o.literalWord()==null) {
                unknownWrites++;
                if(o.uncertain())uncertainUnknownWrites++;
                unknown=true;
                return;
            }
            words.add(o.literalWord());
            literalSources.merge(o.literalWord(),1,Integer::sum);
            if(o.uncertain())
                uncertainLiteralSources.merge(o.literalWord(),1,Integer::sum);
            if(o.uncertain())unknown=true;
        }
        boolean exact(boolean inventoryComplete) {
            return inventoryComplete && modeledMc68332Register &&
                !unknown && sources==1 && words.size()==1 && addresses.size()==1;
        }
        boolean sameAlias(RegisterEvidence other) {
            return other!=null && addresses.equals(other.addresses);
        }
        private String literalQuality() {
            if(literalSources.isEmpty())return "{}";
            List<String> rows=new ArrayList<>();
            for(var e:literalSources.entrySet())
                rows.add(hex(e.getKey(),4)+":"+e.getValue()+
                    "/u"+uncertainLiteralSources.getOrDefault(e.getKey(),0));
            return "{"+String.join(",",rows)+"}";
        }
        String display() {
            String aliases=addresses.stream().map(v->hex(v,6))
                .reduce((a,b)->a+", "+b).orElse("NO_ADDRESS");
            String quality=" [sources="+sources+", writes="+writes+
                ", references="+references+
                ", uncertain="+uncertainSources+
                ", uncertain_references="+uncertainReferences+
                ", unknown_writes="+unknownWrites+
                ", uncertain_unknown_writes="+uncertainUnknownWrites+
                ", literal_quality="+literalQuality()+"]";
            if(words.isEmpty())
                return (unknown?"UNKNOWN":"NO_LITERAL")+" @ "+aliases+quality+
                    (modeledMc68332Register?"":" [UNMODELED_REGISTER]");
            String joined=words.stream().map(v->hex(v,4))
                .reduce((a,b)->a+", "+b).orElse("UNKNOWN");
            String value=(unknown?joined+" + UNKNOWN":joined)+" @ "+aliases+
                quality;
            return modeledMc68332Register?value:
                value+" [UNMODELED_REGISTER]";
        }
        boolean semanticallyEquals(RegisterEvidence other) {
            return other!=null && sources==other.sources &&
                writes==other.writes &&
                uncertainSources==other.uncertainSources &&
                references==other.references &&
                uncertainReferences==other.uncertainReferences &&
                unknownWrites==other.unknownWrites &&
                uncertainUnknownWrites==other.uncertainUnknownWrites &&
                literalSources.equals(other.literalSources) &&
                uncertainLiteralSources.equals(other.uncertainLiteralSources) &&
                words.equals(other.words) &&
                addresses.equals(other.addresses) && unknown==other.unknown;
        }
    }

    private static final class VbrEvidence {
        final TreeSet<Long> bases=new TreeSet<>(Long::compareUnsigned);
        final TreeMap<Long,Integer> baseSources=
            new TreeMap<>(Long::compareUnsigned);
        final TreeMap<Long,Integer> uncertainBaseSources=
            new TreeMap<>(Long::compareUnsigned);
        int sources,uncertainSources,unknownBaseSources;
        boolean unknown;
        void add(VbrObservation o) {
            sources++;
            if(o.uncertain())uncertainSources++;
            if(o.tableBase()==null) {
                unknownBaseSources++;
                unknown=true;
                return;
            }
            bases.add(o.tableBase());
            baseSources.merge(o.tableBase(),1,Integer::sum);
            if(o.uncertain())
                uncertainBaseSources.merge(o.tableBase(),1,Integer::sum);
            if(o.uncertain())unknown=true;
        }
        boolean exact(boolean complete) {
            return complete && !unknown && sources==1 && bases.size()==1;
        }
        private String baseQuality() {
            if(baseSources.isEmpty())return "{}";
            List<String> rows=new ArrayList<>();
            for(var e:baseSources.entrySet())
                rows.add(hex(e.getKey(),6)+":"+e.getValue()+
                    "/u"+uncertainBaseSources.getOrDefault(e.getKey(),0));
            return "{"+String.join(",",rows)+"}";
        }
        String display() {
            String quality=" [sources="+sources+
                ", uncertain="+uncertainSources+
                ", unknown_base="+unknownBaseSources+
                ", base_quality="+baseQuality()+"]";
            if(bases.isEmpty())return (unknown?"UNKNOWN":"NO_SOURCE")+quality;
            String joined=bases.stream().map(v->hex(v,6))
                .reduce((a,b)->a+", "+b).orElse("UNKNOWN");
            return (unknown?joined+" + UNKNOWN":joined)+quality;
        }
        boolean semanticallyEquals(VbrEvidence other) {
            return other!=null && sources==other.sources &&
                uncertainSources==other.uncertainSources &&
                unknownBaseSources==other.unknownBaseSources &&
                baseSources.equals(other.baseSources) &&
                uncertainBaseSources.equals(other.uncertainBaseSources) &&
                bases.equals(other.bases) && unknown==other.unknown;
        }
    }

    public static Report compare(Snapshot left,Snapshot right) {
        Objects.requireNonNull(left,"left");
        Objects.requireNonNull(right,"right");
        if(!left.language().equals(right.language()))
            throw new IllegalArgumentException(
                "Firmware comparison requires the same Ghidra language");
        if(!left.profile().equals(right.profile()))
            throw new IllegalArgumentException(
                "Firmware comparison requires the same explicit MCU profile");

        Map<RegisterKey,RegisterEvidence> a=registerEvidence(left.registers());
        Map<RegisterKey,RegisterEvidence> b=registerEvidence(right.registers());
        TreeSet<RegisterKey> keys=new TreeSet<>();
        keys.addAll(a.keySet());keys.addAll(b.keySet());
        List<Delta> all=new ArrayList<>();
        for(RegisterKey key:keys) {
            RegisterEvidence x=a.get(key),y=b.get(key);
            Delta d=registerDelta(key,x,y,left.registerInventoryComplete(),
                right.registerInventoryComplete());
            if(d!=null)all.add(d);
        }
        if(keys.isEmpty() &&
                (!left.registerInventoryComplete() ||
                 !right.registerInventoryComplete())) {
            all.add(new Delta(Kind.SOURCE_INVENTORY_STATUS,
                "REGISTER_SOURCE_INVENTORY",
                inventoryEvidence(left.registerInventoryComplete(),
                    left.omittedRegisterObservations(),left.registers().size()),
                inventoryEvidence(right.registerInventoryComplete(),
                    right.omittedRegisterObservations(),right.registers().size()),
                State.UNKNOWN_DUE_TO_INCOMPLETE_SOURCE,
                left.registers().size(),right.registers().size()));
        }

        all.addAll(chipSelectWindowDeltas(left,right));
        Delta vbr=vbrDelta(left,right);
        if(vbr!=null)all.add(vbr);

        boolean sameExecutableSha=
            left.executableSha256().equals(right.executableSha256());
        if(sameExecutableSha) {
            for(int i=0;i<all.size();i++) {
                Delta delta=all.get(i);
                if(delta.state()==State.EXACT_CANDIDATE_CHANGE)
                    all.set(i,new Delta(delta.kind(),delta.identity(),
                        delta.leftEvidence(),delta.rightEvidence(),
                        State.AMBIGUOUS_SOURCE_CHANGE,
                        delta.leftSources(),delta.rightSources()));
            }
        }
        all.sort(Comparator.comparing((Delta d)->d.kind().ordinal())
            .thenComparing(Delta::identity).thenComparing(d->d.state().ordinal()));

        int exact=0,ambiguous=0,lonly=0,ronly=0,incomplete=0;
        for(Delta d:all) {
            switch(d.state()) {
                case EXACT_CANDIDATE_CHANGE -> exact++;
                case AMBIGUOUS_SOURCE_CHANGE -> ambiguous++;
                case SOURCE_ONLY_LEFT -> lonly++;
                case SOURCE_ONLY_RIGHT -> ronly++;
                case UNKNOWN_DUE_TO_INCOMPLETE_SOURCE -> incomplete++;
            }
        }
        int shown=Math.min(MAX_DELTA_ROWS,all.size());
        return new Report(left,right,sameExecutableSha,
            exact,ambiguous,lonly,ronly,incomplete,all.size()-shown,
            all.subList(0,shown));
    }

    private static Delta registerDelta(RegisterKey key,RegisterEvidence left,
            RegisterEvidence right,boolean leftComplete,boolean rightComplete) {
        int ls=left==null?0:left.sources,rs=right==null?0:right.sources;
        String lv=left==null?"NO_SOURCE":left.display();
        String rv=right==null?"NO_SOURCE":right.display();
        State state;
        if(!leftComplete || !rightComplete)
            state=State.UNKNOWN_DUE_TO_INCOMPLETE_SOURCE;
        else if(left!=null && right!=null && left.semanticallyEquals(right))
            return null;
        else if(left==null)
            state=State.SOURCE_ONLY_RIGHT;
        else if(right==null)
            state=State.SOURCE_ONLY_LEFT;
        else if(left.exact(true) && right.exact(true) &&
                left.sameAlias(right))
            state=State.EXACT_CANDIDATE_CHANGE;
        else
            state=State.AMBIGUOUS_SOURCE_CHANGE;
        boolean modeled=(left!=null && left.modeledMc68332Register) ||
            (right!=null && right.modeledMc68332Register);
        return new Delta(key.kind(modeled),key.identity(),lv,rv,state,ls,rs);
    }

    private static List<Delta> chipSelectWindowDeltas(
            Snapshot left,Snapshot right) {
        List<ChipSelectContext> a=left.chipSelectContexts();
        List<ChipSelectContext> b=right.chipSelectContexts();
        if(a.isEmpty() && b.isEmpty() &&
                left.chipSelectInventoryComplete() &&
                right.chipSelectInventoryComplete())
            return List.of();

        if(!left.chipSelectInventoryComplete() ||
                !right.chipSelectInventoryComplete()) {
            return List.of(new Delta(Kind.CHIP_SELECT_WINDOW,
                "FUNCTION_LOCAL_CS_CONTEXTS",
                contextSummary(left),contextSummary(right),
                State.UNKNOWN_DUE_TO_INCOMPLETE_SOURCE,a.size(),b.size()));
        }
        if(a.isEmpty() || b.isEmpty()) {
            State state=a.isEmpty()?State.SOURCE_ONLY_RIGHT:
                State.SOURCE_ONLY_LEFT;
            return List.of(new Delta(Kind.CHIP_SELECT_WINDOW,
                "FUNCTION_LOCAL_CS_CONTEXTS",
                contextSummary(left),contextSummary(right),state,
                a.size(),b.size()));
        }
        if(a.size()!=1 || b.size()!=1) {
            return List.of(new Delta(Kind.CHIP_SELECT_WINDOW,
                "FUNCTION_LOCAL_CS_CONTEXTS",
                contextSummary(left),contextSummary(right),
                State.AMBIGUOUS_SOURCE_CHANGE,a.size(),b.size()));
        }

        ChipSelectContext l=a.get(0),r=b.get(0);
        boolean sameSimBase=l.simBase()==r.simBase();
        boolean exactContext=l.singleContextExactCandidate() &&
            r.singleContextExactCandidate() && sameSimBase;
        if(l.words().equals(r.words()) && exactContext)
            return List.of();
        if(l.words().equals(r.words()) && !sameSimBase)
            return List.of(new Delta(Kind.CHIP_SELECT_WINDOW,
                "FUNCTION_LOCAL_CS_CONTEXTS",
                contextEvidence(l),contextEvidence(r),
                State.AMBIGUOUS_SOURCE_CHANGE,1,1));

        ChipSelectModel.Decoder decoder=new ChipSelectModel.Decoder(
            "MC68332","GA-14 detached function-local source context");
        List<Delta> result=new ArrayList<>();
        for(int cs=-1;cs<=10;cs++) {
            String suffix=cs<0?"BT":Integer.toString(cs);
            String pin=cs<=5?"CSPAR0":"CSPAR1";
            Integer lbar=l.words().get("CSBAR"+suffix);
            Integer lor=l.words().get("CSOR"+suffix);
            Integer lpar=l.words().get(pin);
            Integer rbar=r.words().get("CSBAR"+suffix);
            Integer ror=r.words().get("CSOR"+suffix);
            Integer rpar=r.words().get(pin);
            if(Objects.equals(lbar,rbar) && Objects.equals(lor,ror) &&
                    Objects.equals(lpar,rpar))
                continue;
            boolean exact=exactContext &&
                lbar!=null && lor!=null && lpar!=null &&
                rbar!=null && ror!=null && rpar!=null;
            String label=cs<0?"CSBOOT":"CS"+cs;
            String le=windowEvidence(decoder,cs,lbar,lor,lpar,l);
            String re=windowEvidence(decoder,cs,rbar,ror,rpar,r);
            result.add(new Delta(Kind.CHIP_SELECT_WINDOW,label,le,re,
                exact?State.EXACT_CANDIDATE_CHANGE:
                    State.AMBIGUOUS_SOURCE_CHANGE,1,1));
        }
        if(result.isEmpty() &&
                (!l.words().equals(r.words()) ||
                 l.simBase()!=r.simBase() ||
                 l.candidateContexts()!=r.candidateContexts() ||
                 l.uncertain()!=r.uncertain()))
            result.add(new Delta(Kind.CHIP_SELECT_WINDOW,
                "FUNCTION_LOCAL_CS_CONTEXTS",
                contextEvidence(l),contextEvidence(r),
                State.AMBIGUOUS_SOURCE_CHANGE,1,1));
        return List.copyOf(result);
    }

    private static String inventoryEvidence(boolean complete,long omitted,
            int retained) {
        return "complete="+complete+", retained="+retained+", omitted="+omitted;
    }

    private static String contextSummary(Snapshot snapshot) {
        return "contexts="+snapshot.chipSelectContexts().size()+
            ", complete="+snapshot.chipSelectInventoryComplete()+
            ", omitted="+snapshot.omittedChipSelectContexts();
    }

    private static String contextEvidence(ChipSelectContext context) {
        return "source="+hex(context.function(),6)+"/"+
            hex(context.pc(),6)+
            (context.simBase()==0x7ff000L?" MM0":" MM1")+
            ", candidates="+context.candidateContexts()+
            ", uncertain="+context.uncertain()+
            ", words="+context.words().size();
    }

    private static String windowEvidence(ChipSelectModel.Decoder decoder,int cs,
            Integer bar,Integer or,Integer par,ChipSelectContext context) {
        ChipSelectModel.Window window=decoder.window(cs,bar,or,par);
        String prefix=contextEvidence(context)+"; ";
        if(window==null)
            return prefix+"CSBAR=UNKNOWN, CSOR="+word(or)+
                ", CSPAR="+word(par)+", window=UNKNOWN";
        return prefix+window.toSummary();
    }

    private static String word(Integer value) {
        return value==null?"UNKNOWN":hex(value,4);
    }

    private static Delta vbrDelta(Snapshot left,Snapshot right) {
        VbrEvidence a=new VbrEvidence(),b=new VbrEvidence();
        for(VbrObservation o:left.vbr())a.add(o);
        for(VbrObservation o:right.vbr())b.add(o);
        State state;
        if(!left.vbrInventoryComplete() || !right.vbrInventoryComplete())
            state=State.UNKNOWN_DUE_TO_INCOMPLETE_SOURCE;
        else if(a.semanticallyEquals(b))return null;
        else if(a.sources==0)
            state=State.SOURCE_ONLY_RIGHT;
        else if(b.sources==0)
            state=State.SOURCE_ONLY_LEFT;
        else if(a.exact(true) && b.exact(true))
            state=State.EXACT_CANDIDATE_CHANGE;
        else
            state=State.AMBIGUOUS_SOURCE_CHANGE;
        return new Delta(Kind.VBR_BASE,"MOVEC_VBR_CANDIDATE_BASE",
            a.display(),b.display(),state,a.sources,b.sources);
    }

    private static Map<RegisterKey,RegisterEvidence> registerEvidence(
            List<RegisterObservation> observations) {
        Map<RegisterKey,RegisterEvidence> result=new LinkedHashMap<>();
        HardwareProfiles.Profile profile=HardwareProfiles.mc68332();
        for(RegisterObservation o:observations) {
            boolean modeled=profile.register(o.register())!=null;
            // Known MC68332 MM0/MM1 addresses are alternative mappings of one
            // documented register, not two independent semantic registers.
            // Preserve observed aliases inside RegisterEvidence so a mapping
            // change remains visible/ambiguous rather than source-only.
            RegisterKey key=new RegisterKey(o.register(),
                modeled?0L:o.address(),modeled);
            result.computeIfAbsent(key,k->new RegisterEvidence(modeled)).add(o);
        }
        return result;
    }

    private static List<RegisterObservation> canonicalRegisters(
            List<RegisterObservation> input) {
        ArrayList<RegisterObservation> copy=new ArrayList<>(input.size());
        Set<String> identities=new HashSet<>();
        HardwareProfiles.Profile profile=HardwareProfiles.mc68332();
        for(RegisterObservation source:input) {
            if(source==null)
                throw new IllegalArgumentException("Null register observation");
            HardwareProfiles.Register definition=profile.register(source.register());
            RegisterObservation o=definition==null ||
                    definition.name.equals(source.register())?source:
                new RegisterObservation(source.function(),source.pc(),
                    definition.name,source.address(),source.literalWord(),
                    source.write(),source.uncertain());
            // One source instruction cannot have two simultaneous exact
            // destinations for one modeled register merely because MM0/MM1
            // aliases are both valid profile addresses. Collapse the alias
            // dimension for modeled-register duplicate-source identity.
            String id=Long.toUnsignedString(o.function())+"/"+
                Long.toUnsignedString(o.pc())+"/"+o.register()+
                (definition==null?"/"+Long.toUnsignedString(o.address()):"");
            if(!identities.add(id))
                throw new IllegalArgumentException(
                    "Duplicate register source observation");
            copy.add(o);
        }
        copy.sort(Comparator.comparing(RegisterObservation::register)
            .thenComparingLong(RegisterObservation::address)
            .thenComparingLong(RegisterObservation::function)
            .thenComparingLong(RegisterObservation::pc));
        return List.copyOf(copy);
    }

    static boolean sourceWidthMatchesCanonicalRegister(
            String register,int widthBits) {
        if(widthBits!=8 && widthBits!=16 && widthBits!=32)
            return false;
        HardwareProfiles.Register definition=HardwareProfiles.mc68332()
            .register(register);
        return definition==null || definition.widthBits==widthBits;
    }

    private static void validateKnownMc68332Registers(
            List<RegisterObservation> observations) {
        HardwareProfiles.Profile profile=HardwareProfiles.mc68332();
        for(RegisterObservation observation:observations) {
            HardwareProfiles.Register definition=profile.register(
                observation.register());
            if(definition==null) continue; // legacy/unmodeled label stays conservative
            long mm0=profile.absoluteAddress(definition,0);
            long mm1=profile.absoluteAddress(definition,1);
            if(observation.address()!=mm0 && observation.address()!=mm1)
                throw new IllegalArgumentException(
                    "Known MC68332 register uses non-canonical address");
            if(observation.literalWord()!=null) {
                long max=definition.widthBits==32?0xffff_ffffL:
                    (1L<<definition.widthBits)-1L;
                if(Integer.toUnsignedLong(observation.literalWord())>max)
                    throw new IllegalArgumentException(
                        "Known MC68332 register literal exceeds canonical width");
            }
        }
    }

    private static List<VbrObservation> canonicalVbr(List<VbrObservation> input) {
        ArrayList<VbrObservation> copy=new ArrayList<>(input.size());
        Set<String> identities=new HashSet<>();
        for(VbrObservation o:input) {
            if(o==null)throw new IllegalArgumentException("Null VBR observation");
            String id=Long.toUnsignedString(o.function())+"/"+
                Long.toUnsignedString(o.pc());
            if(!identities.add(id))
                throw new IllegalArgumentException("Duplicate VBR source observation");
            copy.add(o);
        }
        copy.sort(Comparator.comparingLong(VbrObservation::function)
            .thenComparingLong(VbrObservation::pc));
        return List.copyOf(copy);
    }

    private static List<ChipSelectContext> canonicalChipSelectContexts(
            List<ChipSelectContext> input) {
        ArrayList<ChipSelectContext> copy=new ArrayList<>(input.size());
        Set<String> identities=new HashSet<>();
        for(ChipSelectContext context:input) {
            if(context==null)
                throw new IllegalArgumentException("Null chip-select context");
            String id=Long.toUnsignedString(context.function())+"/"+
                Long.toUnsignedString(context.pc())+"/"+
                Long.toUnsignedString(context.simBase());
            if(!identities.add(id))
                throw new IllegalArgumentException(
                    "Duplicate chip-select comparison context");
            copy.add(context);
        }
        copy.sort(Comparator.comparingLong(ChipSelectContext::function)
            .thenComparingLong(ChipSelectContext::pc)
            .thenComparingLong(ChipSelectContext::simBase));
        return List.copyOf(copy);
    }

    private static String checkedRegister(String value) {
        String v=checkedText(value,"register");
        if(v.length()>MAX_REGISTER_NAME)
            throw new IllegalArgumentException("Register name too long");
        return v;
    }

    private static String checkedText(String value,String what) {
        if(value==null || value.isBlank() || value.length()>MAX_TEXT)
            throw new IllegalArgumentException("Invalid "+what);
        for(int i=0;i<value.length();i++) {
            char c=value.charAt(i);
            if(Character.isISOControl(c) || Character.getType(c)==Character.FORMAT)
                throw new IllegalArgumentException("Unsafe "+what);
        }
        return value;
    }

    private static String checkedSha(String value) {
        if(!HardwareAnalysisRevision.isVerifiableExecutableSha256(value))
            throw new IllegalArgumentException(
                "Comparison requires canonical executable SHA-256 metadata");
        return value.toLowerCase(Locale.ROOT);
    }

    private static String hex(long value,int width) {
        return String.format(Locale.ROOT,"0x%0"+width+"X",value);
    }
}
