package ghidrassist.core;

import ghidrassist.hardware.HardwareBitfieldSourceLedger;
import java.util.Map;

public final class RAGSimResetStatusCitationViewSelfTest {
    private RAGSimResetStatusCitationViewSelfTest(){}
    private static RAGIndexedPdfPageEvidence.Page evidencePage(
            int physicalPage,String text,String sha,String sourcePath,
            String libraryId,int chunks) {
        if(chunks!=1)
            throw new IllegalArgumentException(
                "Citation fixture helper only builds one-chunk pages");
        return RAGIndexedPdfPageEvidence.join(physicalPage,java.util.List.of(
            new RAGIndexedPdfPageEvidence.Chunk(physicalPage,0,text,sha,
                sourcePath,"pdf",libraryId)));
    }
    private static int checks;
    private static void ok(boolean b,String why){checks++;if(!b)throw new AssertionError(why);}
    private static void denied(Runnable r,String why){
        boolean bad=false;try{r.run();}catch(IllegalArgumentException expected){bad=true;}
        ok(bad,why);
    }
    private static String page(){
        return "MC68332 USER'S MANUAL D-7\n"+
            "D.2.4 RSR - Reset Status Register $YFFA07\n"+
            "15 8 7 6 5 4 3 2 1 0\nNOT USED EXT POW SW HLT 0 LOC SYS TST\n"+
            "EXT - External Reset\nReset caused by an external signal.\n"+
            "POW - Power-Up Reset\nReset caused by the power-up reset circuit.\n"+
            "SW - Software Watchdog Reset\nReset caused by the software watchdog circuit.\n"+
            "HLT - Halt Monitor Reset\nReset caused by the halt monitor.\n"+
            "LOC - Loss of Clock Reset\nReset caused by loss of clock frequency reference.\n"+
            "SYS - System Reset\nReset caused by a RESET instruction.\n"+
            "TST - Test Submodule Reset\nUsed during system test only.\n"+
            "D.2.5 SIMTRE - System Integration Test Register";
    }
    private static Map<Integer,RAGIndexedPdfPageEvidence.Page> pages(){
        return Map.of(221,new RAGIndexedPdfPageEvidence.Page(
            221,page(),HardwareBitfieldSourceLedger.MC68332_PUBLIC_PDF_SHA256,
            "/isolated/MC68332UM.pdf","isolated",1));
    }
    public static void main(String[] args){
        var all=RAGSimResetStatusCitationView.render(
            "MC68332","MC68332UM.pdf",null,pages());
        ok(all.contains("ALL_7_REVIEWED_TEXT_CANDIDATES: true") &&
            all.contains("FIELD: EXT MASK: 0x80") &&
            all.contains("FIELD: TST MASK: 0x1") &&
            all.contains("ALL_7_PINNED_PUBLISHER_EXCERPTS: false") &&
            all.contains("PINNED_PUBLISHER_EXCERPT_SHA256:") &&
            all.contains("MATCHES_PINNED_EXCERPT:") &&
            all.contains("WRITES_HAVE_NO_EFFECT") &&
            all.contains("does not establish which reset occurred"),
            "RSR RAG view retains seven sourced status fields and caution");
        var sys=RAGSimResetStatusCitationView.render(
            "MC68332","MC68332UM.pdf","sys",pages());
        ok(sys.contains("FIELD: SYS MASK: 0x2") &&
            !sys.contains("FIELD: EXT"),
            "single reviewed RSR field selection");
        denied(()->RAGSimResetStatusCitationView.render(
            "CPU32","MC68332UM.pdf",null,pages()),
            "generic CPU32 refused");
        denied(()->RAGSimResetStatusCitationView.render(
            "MC68332","MC68332UM.pdf","invented",pages()),
            "unreviewed RSR field refused");
        var forged=Map.of(221,new RAGIndexedPdfPageEvidence.Page(
            221,page(),"0".repeat(64),"/isolated/MC68332UM.pdf","isolated",1));
        denied(()->RAGSimResetStatusCitationView.render(
            "MC68332","MC68332UM.pdf",null,forged),
            "nonpublisher indexed digest refused");
        denied(()->RAGSimResetStatusCitationView.render(
            "MC68332","bad\nname",null,pages()),
            "unsafe filename refused");
        System.out.println("RAGSimResetStatusCitationViewSelfTest PASS checks="+checks);
    }
}
