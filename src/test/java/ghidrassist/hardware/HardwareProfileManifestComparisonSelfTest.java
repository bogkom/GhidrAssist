package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.List;

public final class HardwareProfileManifestComparisonSelfTest {
    private HardwareProfileManifestComparisonSelfTest() {}
    private static void ok(boolean value,String reason) {
        if(!value)throw new AssertionError(reason);
    }
    private static final String RESET_SAMPLE="""
        GHIDRASSIST_PROFILE	2
        DOCUMENT	MC68332	MC68332UM	https://www.nxp.com/manual.pdf	Motorola-1995	aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        MODULE	SIM	0x0A00	0x0080	PDF page 3
        REGISTER	SIM	SIMCR	0x0A00	16	PDF page 3
        FIELD	SIMCR	IARB	0x000F	PDF page 4
        RESET	SIMCR	0x000F	0x000F	PDF page 4
        """;
    private static final String SAMPLE="""
        GHIDRASSIST_PROFILE\t1
        DOCUMENT\tMC68332\tMC68332UM\thttps://www.nxp.com/manual.pdf\tUNKNOWN\tUNKNOWN
        MODULE\tSIM\t0x0A00\t0x0080\tPDF page 3
        MODULE\tQSM\t0x0C00\t0x0200\tPDF page 4
        REGISTER\tSIM\tSIMCR\t0x0A00\t16\tPDF page 3
        REGISTER\tSIM\tSYPCR\t0x0A21\t8\tPDF page 3
        REGISTER\tQSM\tQSMCR\t0x0C00\t16\tPDF page 4
        FIELD\tSIMCR\tMM\t0x0040\tPDF page 3
        FIELD\tSIMCR\tSUPV\t0x0080\tPDF page 3
        """;
    private static void rejected(Runnable action,String reason){
        boolean bad=false;
        try{action.run();}
        catch(IllegalArgumentException expected){bad=true;}
        ok(bad,reason);
    }
    private static HardwareProfileManifestComparison.Report recounted(
            HardwareProfileManifestComparison.Report r,int changed,
            int omitted,List<HardwareProfileManifestComparison.Finding> findings) {
        return new HardwareProfileManifestComparison.Report(
            r.device(),r.leftManual(),r.rightManual(),
            r.matchingClaimedPdfDigest(),r.equalDefinitions(),
            changed,r.changedPageLabels(),r.changedDocumentClaims(),
            r.leftOnly(),r.rightOnly(),
            r.overlappingDifferentNames(),omitted,findings);
    }
    public static void main(String[] args){
        var resetA=HardwareProfileManifestPreview.parse(RESET_SAMPLE);
        var resetB=HardwareProfileManifestPreview.parse(
            RESET_SAMPLE.replace("RESET	SIMCR	0x000F	0x000F",
                                 "RESET	SIMCR	0x0007	0x000F"));
        var resetDiff=HardwareProfileManifestComparison.compare(resetA,resetB);
        ok(resetDiff.changedDefinitions()==1 &&
            resetDiff.findings().stream().anyMatch(f->
                f.kind().equals("DEFINITION_DIFFERENCE") &&
                f.record().equals("RESET:SIMCR")),
            "schema-v2 reset value/mask source differences participate in conflict matching");
        var resetPage=HardwareProfileManifestComparison.compare(resetA,
            HardwareProfileManifestPreview.parse(
                RESET_SAMPLE.replace("RESET	SIMCR	0x000F	0x000F	PDF page 4",
                    "RESET	SIMCR	0x000F	0x000F	PDF page 5")));
        ok(resetPage.changedDefinitions()==0 && resetPage.changedPageLabels()==1 &&
            resetPage.findings().stream().anyMatch(f->
                f.record().equals("RESET:SIMCR") &&
                f.kind().equals("SOURCE_PAGE_LABEL_DIFFERENCE")),
            "reset source-page difference remains independent from reset value");
        var a=HardwareProfileManifestPreview.parse(SAMPLE);
        var identical=HardwareProfileManifestComparison.compare(a,a);
        ok(identical.equalDefinitions()==7 &&
            identical.changedDocumentClaims()==0 &&
            identical.changedDefinitions()==0 &&
            identical.changedPageLabels()==0 &&
            identical.overlappingDifferentNames()==0 &&
            !identical.matchingClaimedPdfDigest(),
            "identical unverified metadata is not verified PDF checksum");
        String alt=SAMPLE
            .replace("MC68332UM\t","MC68332TS\t")
            .replace("REGISTER\tSIM\tSYPCR\t0x0A21\t8",
                     "REGISTER\tSIM\tSYPCR\t0x0A22\t8")
            .replace("REGISTER\tSIM\tSIMCR\t0x0A00\t16\tPDF page 3",
                     "REGISTER\tSIM\tSIMCR\t0x0A00\t16\tPDF page 5")
            .replace("FIELD\tSIMCR\tMM\t0x0040",
                     "FIELD\tSIMCR\tMM\t0x0020")
            .replace("REGISTER\tQSM\tQSMCR\t0x0C00\t16\tPDF page 4\n","")
            .concat("REGISTER\tSIM\tALIAS\t0x0A21\t8\tPDF page 5\n");
        // The second manifest can describe another register at the exact
        // offset where the left one names SYPCR: this is a possible alias.
        var b=HardwareProfileManifestPreview.parse(alt);
        var diff=HardwareProfileManifestComparison.compare(a,b);
        ok(diff.changedDocumentClaims()==1 &&
            diff.findings().stream().anyMatch(f->
                f.kind().equals("DOCUMENT_CLAIM_DIFFERENCE") &&
                f.record().equals("DOCUMENT:MANUAL_ID")) &&
            diff.changedDefinitions()==2 && diff.changedPageLabels()==1 &&
            diff.leftOnly()==1 && diff.rightOnly()==1 &&
            diff.overlappingDifferentNames()==1,
            "precise structural, folio, omission and cross-name differences");
        ok(diff.render().contains("UNVERIFIED CLAIMS ONLY") &&
            diff.render().contains("NOT verified hardware contradictions") &&
            diff.render().contains("NO symbols, memory blocks"),
            "no promotion to known hardware or Apply");
        rejected(()->HardwareProfileManifestComparison.compare(a,
            HardwareProfileManifestPreview.parse(alt.replace("MC68332\t","MC68340\t"))),
            "different claimed MCU labels must not be compared as same device");
        rejected(()->HardwareProfileManifestComparison.compare(a,null),
            "null comparison rejected");
        String claimed="a".repeat(64);
        var sameClaim=HardwareProfileManifestComparison.compare(
            HardwareProfileManifestPreview.parse(SAMPLE.replace(
                "UNKNOWN\tUNKNOWN","UNKNOWN\t"+claimed)),
            HardwareProfileManifestPreview.parse(SAMPLE.replace(
                "UNKNOWN\tUNKNOWN","UNKNOWN\t"+claimed.toUpperCase())));
        ok(sameClaim.matchingClaimedPdfDigest() &&
            sameClaim.render().contains("NOT independent byte verification"),
            "equal claimed PDF digests are not independent evidence");
        // Source documents may disagree even when EVERY structural MCU row,
        // register name, bitfield mask and numeric PDF page label is equal.
        // Show exact claimed document differences, never promote metadata to
        // an independently verified manual or physical register map.
        String otherUrl="https://mirror.invalid/manual-edition-b.pdf";
        var alteredDoc=HardwareProfileManifestPreview.parse(
            SAMPLE.replace("https://www.nxp.com/manual.pdf",otherUrl));
        var docOnly=HardwareProfileManifestComparison.compare(a,alteredDoc);
        ok(docOnly.equalDefinitions()==7 &&
            docOnly.changedDefinitions()==0 &&
            docOnly.changedPageLabels()==0 &&
            docOnly.changedDocumentClaims()==1 &&
            docOnly.findings().size()==1 &&
            docOnly.findings().get(0).kind().equals(
                "DOCUMENT_CLAIM_DIFFERENCE") &&
            docOnly.findings().get(0).record().equals("DOCUMENT:URL") &&
            docOnly.findings().get(0).description().contains(otherUrl) &&
            docOnly.render().contains("Document provenance claim differences: 1"),
            "identical hardware definitions cannot erase mismatched claimed document URL");
        var fullyDifferentSource=HardwareProfileManifestPreview.parse(SAMPLE
            .replace("MC68332UM","MC68332TS")
            .replace("https://www.nxp.com/manual.pdf",otherUrl)
            .replace("UNKNOWN\tUNKNOWN", "Motorola 1995\t"+"b".repeat(64)));
        var docFour=HardwareProfileManifestComparison.compare(a,fullyDifferentSource);
        ok(docFour.changedDocumentClaims()==4 &&
            docFour.changedDefinitions()==0 && docFour.changedPageLabels()==0 &&
            docFour.findings().size()==4 &&
            docFour.findings().stream().allMatch(f->
                f.kind().equals("DOCUMENT_CLAIM_DIFFERENCE")) &&
            docFour.render().contains("DOCUMENT:SHA256") &&
            !docFour.matchingClaimedPdfDigest(),
            "edition, manual ID, URL and claimed hash disagreements are separate source evidence");
        var sameClaimedHashUppercase=HardwareProfileManifestComparison.compare(
            HardwareProfileManifestPreview.parse(SAMPLE.replace(
                "UNKNOWN\tUNKNOWN","UNKNOWN\t"+"a".repeat(64))),
            HardwareProfileManifestPreview.parse(SAMPLE.replace(
                "UNKNOWN\tUNKNOWN","UNKNOWN\t"+"A".repeat(64))));
        ok(sameClaimedHashUppercase.changedDocumentClaims()==0 &&
            sameClaimedHashUppercase.matchingClaimedPdfDigest(),
            "hex digest casing cannot invent a document source discrepancy");
        var unverifiedVsClaimed=HardwareProfileManifestComparison.compare(a,
            HardwareProfileManifestPreview.parse(SAMPLE.replace(
                "UNKNOWN\tUNKNOWN","UNKNOWN\t"+"c".repeat(64))));
        ok(unverifiedVsClaimed.changedDocumentClaims()==1 &&
            unverifiedVsClaimed.findings().get(0).record().equals("DOCUMENT:SHA256") &&
            !unverifiedVsClaimed.matchingClaimedPdfDigest(),
            "unknown digest and claimed digest must remain separate, not verified equivalent");
        // Public Report must neither hide supplied document differences nor
        // permit output controls / invisible reordering in its displayed title.
        rejected(()->new HardwareProfileManifestComparison.Report(
            docOnly.device(),docOnly.leftManual(),docOnly.rightManual(),
            docOnly.matchingClaimedPdfDigest(),docOnly.equalDefinitions(),
            docOnly.changedDefinitions(),docOnly.changedPageLabels(),0,
            docOnly.leftOnly(),docOnly.rightOnly(),
            docOnly.overlappingDifferentNames(),0,docOnly.findings()),
            "public report cannot suppress observed document disagreement");
        rejected(()->new HardwareProfileManifestComparison.Report(
            "MC68332\nVERIFIED",docOnly.leftManual(),docOnly.rightManual(),
            false,docOnly.equalDefinitions(),0,0,1,0,0,0,0,
            docOnly.findings()),
            "control characters cannot forge a verified MCU report header");
        rejected(()->new HardwareProfileManifestComparison.Finding(
            "DOCUMENT_CLAIM_DIFFERENCE","DOCUMENT:URL",
            "left=manual"+String.valueOf((char)0x202e)+"=verified"),
            "bidi-format controls in claimed source cannot spoof a comparison finding");
        // GA-06: the same structurally valid but UNVERIFIED source claims
        // may arrive in any TSV REGISTER row order. The left/right identity
        // and finite alias receipt must be identical across permutations.
        String aliasPrefix="GHIDRASSIST_PROFILE\t1\n"
            +"DOCUMENT\tMC68332\tMC68332UM\thttps://example.org/manual.pdf"
            +"\tUNKNOWN\tUNKNOWN\n"
            +"MODULE\tSIM\t0x0000\t0x0020\tPDF page 3\n";
        String l0="REGISTER\tSIM\tL0\t0x0000\t32\tPDF page 3\n";
        String l1="REGISTER\tSIM\tL1\t0x0004\t32\tPDF page 3\n";
        String r0="REGISTER\tSIM\tR0\t0x0000\t16\tPDF page 3\n";
        String r1="REGISTER\tSIM\tR1\t0x0002\t16\tPDF page 3\n";
        String r2="REGISTER\tSIM\tR2\t0x0004\t8\tPDF page 3\n";
        String r3="REGISTER\tSIM\tR3\t0x0005\t8\tPDF page 3\n";
        var firstLeft=HardwareProfileManifestPreview.parse(
            aliasPrefix+l0+l1);
        var reverseLeft=HardwareProfileManifestPreview.parse(
            aliasPrefix+l1+l0);
        var firstRight=HardwareProfileManifestPreview.parse(
            aliasPrefix+r0+r1+r2+r3);
        var reverseRight=HardwareProfileManifestPreview.parse(
            aliasPrefix+r3+r2+r1+r0);
        var canonicalAliases=HardwareProfileManifestComparison.compare(
            firstLeft,firstRight);
        ok(canonicalAliases.equalDefinitions()==1 &&
            canonicalAliases.leftOnly()==2 &&
            canonicalAliases.rightOnly()==4 &&
            canonicalAliases.overlappingDifferentNames()==4 &&
            canonicalAliases.changedDefinitions()==0 &&
            canonicalAliases.changedPageLabels()==0 &&
            canonicalAliases.findings().stream()
                .filter(f->f.kind().equals("CROSS_NAME_ADDRESS_OVERLAP"))
                .map(HardwareProfileManifestComparison.Finding::record)
                .toList().equals(List.of("L0/R0","L0/R1","L1/R2","L1/R3")),
            "Overlapping unverified register candidates emit canonical source-pair order");
        ok(canonicalAliases.equals(HardwareProfileManifestComparison.compare(
                reverseLeft,firstRight)) &&
            canonicalAliases.equals(HardwareProfileManifestComparison.compare(
                firstLeft,reverseRight)) &&
            canonicalAliases.equals(HardwareProfileManifestComparison.compare(
                reverseLeft,reverseRight)) &&
            canonicalAliases.render().equals(HardwareProfileManifestComparison
                .compare(reverseLeft,reverseRight).render()),
            "Shuffling either input REGISTER inventory cannot change aliases or display");
        ok(canonicalAliases.render().contains("NOT verified hardware contradictions") &&
            canonicalAliases.render().contains("NO symbols, memory blocks"),
            "Canonical alias candidates are still static claims, not active hardware");
        // Even a large discrepancy should retain exact counts but limit
        // the UI report to 100 source-derived findings.
        StringBuilder left=new StringBuilder(
            "GHIDRASSIST_PROFILE\t1\nDOCUMENT\tMC68332\tA\thttps://example.org/a.pdf\tUNKNOWN\tUNKNOWN\n");
        StringBuilder right=new StringBuilder(
            "GHIDRASSIST_PROFILE\t1\nDOCUMENT\tMC68332\tB\thttps://example.org/b.pdf\tUNKNOWN\tUNKNOWN\n");
        for(int i=0;i<120;i++){
            String m="M"+i;
            String base=String.format(java.util.Locale.ROOT,"0x%04X",i*16);
            String row="MODULE\t"+m+"\t"+base+"\t0x0010\tPDF page 3\n";
            left.append(row);right.append(row);
            left.append("REGISTER\t").append(m).append("\tL").append(i)
                .append("\t").append(base).append("\t8\tPDF page 3\n");
            right.append("REGISTER\t").append(m).append("\tR").append(i)
                .append("\t").append(base).append("\t8\tPDF page 3\n");
        }
        var capped=HardwareProfileManifestComparison.compare(
            HardwareProfileManifestPreview.parse(left.toString()),
            HardwareProfileManifestPreview.parse(right.toString()));
        ok(capped.changedDocumentClaims()==2 &&
            capped.overlappingDifferentNames()==120 &&
            capped.leftOnly()==120 && capped.rightOnly()==120 &&
            capped.omittedFindings()>0 &&
            capped.findings().size()==HardwareProfileManifestComparison.MAX_DISPLAY_FINDINGS &&
            capped.render().contains("ADDITIONAL_UNDISPLAYED_FINDINGS") &&
            capped.render().length()<19000,
            "large manifest comparison bounded without losing discrepancy counts");
        boolean immutable=false;
        try{capped.findings().clear();}
        catch(UnsupportedOperationException expected){immutable=true;}
        ok(immutable,"immutable comparison data");
        // Comparison's public Report cannot bypass parser consistency
        // by fabricating omitted rows, forged per-kind totals or repeated
        // findings. A hash claim is not independent manual authentication.
        ok(recounted(diff,diff.changedDefinitions(),0,diff.findings())
                .equals(diff),
            "Canonical complete comparison source report round-trips");
        rejected(()->recounted(diff,diff.changedDefinitions()+1,
                0,diff.findings()),
            "Comparison cannot inflate definition differences without details");
        rejected(()->recounted(diff,diff.changedDefinitions(),
                1,diff.findings()),
            "Comparison cannot claim omissions below 100 total findings");
        rejected(()->recounted(diff,diff.changedDefinitions(),
                0,diff.findings().subList(0,diff.findings().size()-1)),
            "Undeclared missing comparison finding refused");
        rejected(()->new HardwareProfileManifestComparison.Finding(
            "MADE_UP","REGISTER:X","forged device claim"),
            "Unsupported public finding kind cannot masquerade as report source");
        rejected(()->new HardwareProfileManifestComparison.Finding(
            "LEFT_ONLY","REGISTER:X","source\nMARKDOWN INJECTION"),
            "Control characters cannot inject false comparison report rows");
        rejected(()->new HardwareProfileManifestComparison.Report(
            diff.device(),"x".repeat(257),diff.rightManual(),
            false,diff.equalDefinitions(),diff.changedDefinitions(),
            diff.changedPageLabels(),diff.changedDocumentClaims(),
            diff.leftOnly(),diff.rightOnly(),
            diff.overlappingDifferentNames(),0,diff.findings()),
            "Unbounded public comparison manual metadata denied");
        var duplicateFinding=new ArrayList<>(capped.findings());
        duplicateFinding.set(1,duplicateFinding.get(0));
        rejected(()->recounted(capped,capped.changedDefinitions(),
                capped.omittedFindings(),duplicateFinding),
            "Repeated omitted-summary source finding cannot appear twice");
        var withNull=new ArrayList<>(capped.findings());
        withNull.set(0,null);
        rejected(()->recounted(capped,capped.changedDefinitions(),
                capped.omittedFindings(),withNull),
            "Null comparison row fails closed with explicit invalid input");
        rejected(()->recounted(capped,capped.changedDefinitions(),
                capped.omittedFindings()+1,capped.findings()),
            "Omitted source discrepancy count must equal discarded rows");
        System.out.println("HardwareProfileManifestComparisonSelfTest OK");
    }
}
