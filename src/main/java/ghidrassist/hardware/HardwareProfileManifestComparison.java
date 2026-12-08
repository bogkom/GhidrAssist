package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Read-only reconciliation of TWO independently supplied, structurally valid
 * MCU-profile manifest previews. Differences are claims for human review:
 * neither manifest is an authoritative source for device or silicon behavior.
 *
 * No Ghidra APIs, automatic import, network calls, file access or mutations.
 */
public final class HardwareProfileManifestComparison {
    private HardwareProfileManifestComparison() {}
    public static final int MAX_DISPLAY_FINDINGS=100;
    public record Finding(String kind,String record,String description) {
        public Finding {
            if(kind==null || record==null || description==null ||
                    !List.of("RIGHT_ONLY","LEFT_ONLY","DEFINITION_DIFFERENCE",
                        "SOURCE_PAGE_LABEL_DIFFERENCE","CROSS_NAME_ADDRESS_OVERLAP",
                        "DOCUMENT_CLAIM_DIFFERENCE")
                        .contains(kind) ||
                    record.isBlank() || record.length()>160 ||
                    description.isBlank() || description.length()>1024 ||
                    record.codePoints().anyMatch(cp->Character.isISOControl(cp) ||
                        Character.getType(cp)==Character.FORMAT ||
                        Character.getType(cp)==Character.SURROGATE) ||
                    description.codePoints().anyMatch(cp->Character.isISOControl(cp) ||
                        Character.getType(cp)==Character.FORMAT ||
                        Character.getType(cp)==Character.SURROGATE))
                throw new IllegalArgumentException(
                    "Malformed external profile comparison source finding");
        }
    }
    public record Report(String device, String leftManual, String rightManual,
            boolean matchingClaimedPdfDigest, int equalDefinitions,
            int changedDefinitions, int changedPageLabels,
            int changedDocumentClaims,int leftOnly, int rightOnly,
            int overlappingDifferentNames,
            int omittedFindings, List<Finding> findings) {
        /** Compatibility with earlier source-only callers. Legacy records
         * contain no verified document claim differences, never invented ones. */
        public Report(String device,String leftManual,String rightManual,
                boolean matchingClaimedPdfDigest,int equalDefinitions,
                int changedDefinitions,int changedPageLabels,
                int leftOnly,int rightOnly,int overlappingDifferentNames,
                int omittedFindings,List<Finding> findings) {
            this(device,leftManual,rightManual,matchingClaimedPdfDigest,
                equalDefinitions,changedDefinitions,changedPageLabels,0,
                leftOnly,rightOnly,overlappingDifferentNames,omittedFindings,findings);
        }
        public Report {
            if(device==null || !device.matches("[A-Za-z][A-Za-z0-9_]{0,63}") ||
                    leftManual==null || !leftManual.matches("[A-Za-z0-9 ._/-]{1,256}") ||
                    rightManual==null || !rightManual.matches("[A-Za-z0-9 ._/-]{1,256}") ||
                    equalDefinitions<0 || changedDefinitions<0 ||
                    changedPageLabels<0 || changedDocumentClaims<0 ||
                    changedDocumentClaims>4 || leftOnly<0 || rightOnly<0 ||
                    overlappingDifferentNames<0 || omittedFindings<0 ||
                    (long)equalDefinitions+changedDefinitions+leftOnly+rightOnly>
                        2L*HardwareProfileManifestPreview.MAX_ROWS ||
                    findings==null || findings.size()>MAX_DISPLAY_FINDINGS ||
                    findings.stream().anyMatch(Objects::isNull))
                throw new IllegalArgumentException(
                    "Unbounded external profile comparison summary");
            long noted=(long)changedDefinitions+changedPageLabels+
                changedDocumentClaims+leftOnly+rightOnly+overlappingDifferentNames;
            if(findings.size()!=Math.min(noted,MAX_DISPLAY_FINDINGS) ||
                    omittedFindings!=Math.max(0L,noted-MAX_DISPLAY_FINDINGS))
                throw new IllegalArgumentException(
                    "Claimed profile source discrepancy count contradicts retained findings");
            Map<String,Integer> expected=Map.of(
                "RIGHT_ONLY",rightOnly,"LEFT_ONLY",leftOnly,
                "DEFINITION_DIFFERENCE",changedDefinitions,
                "SOURCE_PAGE_LABEL_DIFFERENCE",changedPageLabels,
                "DOCUMENT_CLAIM_DIFFERENCE",changedDocumentClaims,
                "CROSS_NAME_ADDRESS_OVERLAP",overlappingDifferentNames);
            Map<String,Integer> actual=new HashMap<>();
            var distinct=new HashSet<String>();
            for(Finding finding:findings) {
                String identity=finding.kind()+"\u0000"+finding.record();
                int amount=actual.merge(finding.kind(),1,Integer::sum);
                if(!distinct.add(identity) || amount>expected.get(finding.kind()))
                    throw new IllegalArgumentException(
                        "Duplicate or inconsistent source discrepancy finding");
            }
            if(omittedFindings==0)
                for(var item:expected.entrySet())
                    if(actual.getOrDefault(item.getKey(),0)!=item.getValue())
                        throw new IllegalArgumentException(
                            "Incomplete source discrepancy detail without omission marker");
            findings=List.copyOf(findings);
        }
        public String render() {
            StringBuilder out=new StringBuilder(
                "EXTERNAL MCU PROFILE COMPARISON — UNVERIFIED CLAIMS ONLY\n\n")
                .append("Device label (both manifests): ").append(device).append("\n")
                .append("Left manual/edition: ").append(leftManual).append("\n")
                .append("Right manual/edition: ").append(rightManual).append("\n")
                .append("Matching *claimed* non-UNKNOWN PDF SHA-256: ")
                    .append(matchingClaimedPdfDigest).append("\n\n")
                .append("Identical definitions: ").append(equalDefinitions).append("\n")
                .append("Different definitions: ").append(changedDefinitions).append("\n")
                .append("Source page-label differences: ").append(changedPageLabels).append("\n")
                .append("Document provenance claim differences: ")
                    .append(changedDocumentClaims).append("\n")
                .append("Only in left: ").append(leftOnly).append("\n")
                .append("Only in right: ").append(rightOnly).append("\n")
                .append("Overlapping register addresses with distinct names: ")
                    .append(overlappingDifferentNames).append("\n")
                .append("Detailed findings retained: ").append(findings.size())
                .append("; omitted: ").append(omittedFindings).append("\n\n")
                .append("Differences are NOT verified hardware contradictions. ")
                .append("A changed manual edition, different PDF folio scheme, ")
                .append("alias or alternate name may explain them. An equal ")
                .append("claimed checksum is NOT independent byte verification.\n")
                .append("NO symbols, memory blocks, active device profiles, ")
                .append("Ghidra projects, RAG indexes or firmware changed.\n\n");
            for(Finding f:findings)
                out.append("- ").append(f.kind()).append(" [")
                    .append(f.record()).append("]: ")
                    .append(f.description()).append("\n");
            if(omittedFindings>0)
                out.append("- ADDITIONAL_UNDISPLAYED_FINDINGS: ")
                    .append(omittedFindings)
                    .append(" (review the source manifests; never treat this comparison ")
                    .append("as complete item-by-item evidence)\n");
            return out.toString();
        }
    }
    private record Entry(String definition,String page) {}
    private static final class Accumulator {
        final List<Finding> findings=new ArrayList<>();
        int equal,changed,pages,changedDocs,leftOnly,rightOnly,overlaps,omitted;
        void note(String kind,String key,String explanation) {
            if(findings.size()<MAX_DISPLAY_FINDINGS)
                findings.add(new Finding(kind,key,explanation));
            else omitted++;
        }
        /** Do not conflate equal hardware rows with equal manual provenance.
         * These are differences between unverified document claims, never
         * verification of either linked manual or claimed SHA-256 digest. */
        private void sourceClaim(String component,String left,String right,
                boolean caseInsensitive) {
            boolean same=caseInsensitive?left.equalsIgnoreCase(right):
                left.equals(right);
            if(same)return;
            changedDocs++;
            note("DOCUMENT_CLAIM_DIFFERENCE","DOCUMENT:"+component,
                "left="+left+"; right="+right);
        }
        void compareDocuments(HardwareProfileManifestPreview.Source left,
                HardwareProfileManifestPreview.Source right) {
            sourceClaim("MANUAL_ID",left.manualId(),right.manualId(),true);
            sourceClaim("URL",left.url(),right.url(),false);
            sourceClaim("EDITION",left.edition(),right.edition(),false);
            sourceClaim("SHA256",left.claimedSha256(),right.claimedSha256(),true);
        }
        void compare(String type, Map<String,Entry> a, Map<String,Entry> b) {
            TreeSet<String> keys=new TreeSet<>(a.keySet());
            keys.addAll(b.keySet());
            for(String key:keys) {
                Entry left=a.get(key),right=b.get(key);
                String qualified=type+":"+key;
                if(left==null) {
                    rightOnly++;note("RIGHT_ONLY",qualified,right.definition());
                }else if(right==null) {
                    leftOnly++;note("LEFT_ONLY",qualified,left.definition());
                }else if(!left.definition().equals(right.definition())) {
                    changed++;
                    note("DEFINITION_DIFFERENCE",qualified,
                        "left="+left.definition()+"; right="+right.definition());
                }else {
                    equal++;
                }
                // Page-label changes are independently reported even when
                // structural definitions agree. A label is NOT proof of a
                // physical PDF page in either claimed edition.
                if(left!=null && right!=null && !left.page().equals(right.page())) {
                    pages++;
                    note("SOURCE_PAGE_LABEL_DIFFERENCE",qualified,
                        "left="+left.page()+"; right="+right.page());
                }
            }
        }
    }
    private static String norm(String name) {
        return name.toUpperCase(Locale.ROOT);
    }
    private static Map<String,Entry> modules(HardwareProfileManifestPreview.Preview p) {
        Map<String,Entry> map=new TreeMap<>();
        for(var m:p.modules())
            map.put(norm(m.id()),new Entry(
                String.format(Locale.ROOT,"offset=0x%04X size=0x%04X",
                    m.offset(),m.size()),m.page()));
        return map;
    }
    private static Map<String,Entry> registers(HardwareProfileManifestPreview.Preview p) {
        Map<String,Entry> map=new TreeMap<>();
        for(var r:p.registers())
            map.put(norm(r.name()),new Entry(
                String.format(Locale.ROOT,"module=%s offset=0x%04X width=%d",
                    norm(r.module()),r.offset(),r.widthBits()),r.page()));
        return map;
    }
    private static Map<String,Entry> fields(HardwareProfileManifestPreview.Preview p) {
        Map<String,Entry> map=new TreeMap<>();
        for(var f:p.fields())
            map.put(norm(f.register())+"."+norm(f.name()),new Entry(
                String.format(Locale.ROOT,"mask=0x%08X",f.mask()),f.page()));
        return map;
    }
    private static Map<String,Entry> resets(HardwareProfileManifestPreview.Preview p) {
        Map<String,Entry> map=new TreeMap<>();
        for(var r:p.resets())
            map.put(norm(r.register()),new Entry(
                String.format(Locale.ROOT,"value=0x%08X mask=0x%08X",
                    r.value(),r.mask()),r.page()));
        return map;
    }
    public static Report compare(HardwareProfileManifestPreview.Preview left,
            HardwareProfileManifestPreview.Preview right) {
        if(left==null || right==null || left.source()==null || right.source()==null)
            throw new IllegalArgumentException("Two parsed profiles required");
        if(!left.source().device().equalsIgnoreCase(right.source().device()))
            throw new IllegalArgumentException(
                "Different device labels: comparison refused; no inferred MCU identity");
        Accumulator acc=new Accumulator();
        acc.compareDocuments(left.source(),right.source());
        acc.compare("MODULE",modules(left),modules(right));
        acc.compare("REGISTER",registers(left),registers(right));
        acc.compare("FIELD",fields(left),fields(right));
        acc.compare("RESET",resets(left),resets(right));
        // A renamed register can collide with another manifest's register
        // at the same address. This is a POSSIBLE alias, not proof of error.
        // Sort BOTH source inventories by canonical register identity before
        // the pairwise scan. Unlike the name-keyed definition comparisons
        // above, raw manifest row order must not decide which alias pairs
        // survive the finite public evidence display budget.
        Comparator<HardwareProfileManifestPreview.Register> byIdentity=
            Comparator.comparing((HardwareProfileManifestPreview.Register r)->
                norm(r.name())).thenComparingInt(r->r.offset());
        List<HardwareProfileManifestPreview.Register> leftRegisters=
            new ArrayList<>(left.registers());
        List<HardwareProfileManifestPreview.Register> rightRegisters=
            new ArrayList<>(right.registers());
        leftRegisters.sort(byIdentity);
        rightRegisters.sort(byIdentity);
        for(var a:leftRegisters)for(var b:rightRegisters)
            if(!a.name().equalsIgnoreCase(b.name()) &&
                    a.offset()<b.end() && b.offset()<a.end()) {
                acc.overlaps++;
                acc.note("CROSS_NAME_ADDRESS_OVERLAP",
                    norm(a.name())+"/"+norm(b.name()),
                    String.format(Locale.ROOT,
                        "left [0x%04X,0x%04X); right [0x%04X,0x%04X)",
                        a.offset(),a.end(),b.offset(),b.end()));
            }
        String lhs=left.source().claimedSha256(),rhs=right.source().claimedSha256();
        boolean sameDigest=lhs.matches("[0-9a-fA-F]{64}") &&
            lhs.equalsIgnoreCase(rhs);
        return new Report(left.source().device(),
            left.source().manualId()+" / "+left.source().edition(),
            right.source().manualId()+" / "+right.source().edition(),
            sameDigest,acc.equal,acc.changed,acc.pages,acc.changedDocs,
            acc.leftOnly,acc.rightOnly,acc.overlaps,acc.omitted,acc.findings);
    }
}
