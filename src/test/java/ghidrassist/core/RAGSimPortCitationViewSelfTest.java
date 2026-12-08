package ghidrassist.core;

import ghidrassist.hardware.HardwareBitfieldSourceLedger;
import java.util.Map;

public final class RAGSimPortCitationViewSelfTest {
    private RAGSimPortCitationViewSelfTest(){}
    private static int checks;
    private static void ok(boolean b,String why){checks++;if(!b)throw new AssertionError(why);}
    private static void denied(Runnable r,String why){
        boolean bad=false;try{r.run();}catch(IllegalArgumentException expected){bad=true;}
        ok(bad,why);
    }
    private static String e(){
        return "MC68332 USER'S MANUAL D-8\n"+
            "D.2.6 PORTE0/PORTE1 - Port E Data Register $YFFA11, $YFFA13\n"+
            "NOT USED PE7 PE6 PE5 PE4 PE3 PE2 PE1 PE0\n"+
            "PORTE is an internal data latch that can be read or written at any time.\n"+
            "D.2.7 DDRE - Port E Data Direction Register $YFFA15\n"+
            "NOT USED DDE7 DDE6 DDE5 DDE4 DDE3 DDE2 DDE1 DDE0\n"+
            "Bits in this register control the direction. Setting output and clearing input.\n"+
            "D.2.8 PEPAR - Port E Pin Assignment Register $YFFA17\n"+
            "NOT USED PEPA7 PEPA6 PEPA5 PEPA4 PEPA3 PEPA2 PEPA1 PEPA0\n"+
            "Port E Pin Assignments SIZ1 SIZ0 AS DS RMC AVEC DSACK1 DSACK0";
    }
    private static String f(){
        return "MC68332 USER'S MANUAL D-9\n"+
            "D.2.9 PORTF0/PORTF1 - Port F Data Register $YFFA19, $YFFA1B\n"+
            "NOT USED PF7 PF6 PF5 PF4 PF3 PF2 PF1 PF0\n"+
            "PORTF is an internal data latch that can be read or written at any time.\n"+
            "D.2.10 DDRF - Port F Data Direction Register $YFFA1D\n"+
            "NOT USED DDF7 DDF6 DDF5 DDF4 DDF3 DDF2 DDF1 DDF0\n"+
            "Bits in this register control the direction. Setting output and clearing input.\n"+
            "D.2.11 PFPAR - Port F Pin Assignment Register $YFFA1F\n"+
            "NOT USED PFPA7 PFPA6 PFPA5 PFPA4 PFPA3 PFPA2 PFPA1 PFPA0\n"+
            "Port F Pin Assignments IRQ7 IRQ6 IRQ5 IRQ4 IRQ3 IRQ2 IRQ1 MODCLK";
    }
    private static Map<Integer,RAGIndexedPdfPageEvidence.Page> pages(){
        String sha=HardwareBitfieldSourceLedger.MC68332_PUBLIC_PDF_SHA256;
        return Map.of(
            222,new RAGIndexedPdfPageEvidence.Page(
                222,e(),sha,"/isolated/MC68332UM.pdf","isolated",1),
            223,new RAGIndexedPdfPageEvidence.Page(
                223,f(),sha,"/isolated/MC68332UM.pdf","isolated",1));
    }
    public static void main(String[] args){
        var pe=RAGSimPortCitationView.render(
            "MC68332","MC68332UM.pdf","PEPAR",null,pages());
        ok(pe.contains("REGISTER_SOURCE_STATE: MATCHED_SOURCE_CANDIDATE") &&
            pe.contains("FIELD: PEPA7 MASK: 0x80") &&
            pe.contains("1=SIZ1") &&
            pe.contains("FIELD: PEPA0 MASK: 0x1") &&
            pe.contains("1=DSACK0") &&
            pe.contains("INDEXED_TEXT_STRUCTURAL_SOURCE_NOT_CURRENT_FILE_AUTHENTICATION") &&
            pe.contains("no physical pin level"),
            "PEPAR indexed view preserves source structure and static caveat");
        var pf0=RAGSimPortCitationView.render(
            "MC68332","MC68332UM.pdf","PFPAR","pfpa0",pages());
        ok(pf0.contains("FIELD: PFPA0 MASK: 0x1") &&
            pf0.contains("1=MODCLK") &&
            !pf0.contains("FIELD: PFPA7"),
            "single PFPAR field selection");
        var ddre=RAGSimPortCitationView.render(
            "MC68332","MC68332UM.pdf","DDRE","DDE7",pages());
        ok(ddre.contains("FIELD: DDE7 MASK: 0x80") &&
            ddre.contains("1=output, 0=input"),
            "DDRE direction semantics are source-scoped");
        denied(()->RAGSimPortCitationView.render(
            "CPU32","MC68332UM.pdf","PEPAR",null,pages()),
            "generic CPU32 refused");
        denied(()->RAGSimPortCitationView.render(
            "MC68332","MC68332UM.pdf","PORTC",null,pages()),
            "unreviewed port register refused");
        denied(()->RAGSimPortCitationView.render(
            "MC68332","MC68332UM.pdf","PEPAR","invented",pages()),
            "unreviewed port field refused");
        var forged=Map.of(
            222,new RAGIndexedPdfPageEvidence.Page(
                222,e(),"0".repeat(64),"/isolated/MC68332UM.pdf","isolated",1),
            223,new RAGIndexedPdfPageEvidence.Page(
                223,f(),"0".repeat(64),"/isolated/MC68332UM.pdf","isolated",1));
        denied(()->RAGSimPortCitationView.render(
            "MC68332","MC68332UM.pdf","PEPAR",null,forged),
            "nonpublisher indexed digest refused");
        var mismatched=Map.of(
            222,new RAGIndexedPdfPageEvidence.Page(
                222,e(),HardwareBitfieldSourceLedger.MC68332_PUBLIC_PDF_SHA256,
                "/isolated/A.pdf","isolated",1),
            223,new RAGIndexedPdfPageEvidence.Page(
                223,f(),HardwareBitfieldSourceLedger.MC68332_PUBLIC_PDF_SHA256,
                "/isolated/B.pdf","isolated",1));
        denied(()->RAGSimPortCitationView.render(
            "MC68332","MC68332UM.pdf","PFPAR",null,mismatched),
            "cross-document D-8/D-9 snapshot refused");
        denied(()->RAGSimPortCitationView.render(
            "MC68332","bad\nname","PEPAR",null,pages()),
            "unsafe filename refused");
        System.out.println("RAGSimPortCitationViewSelfTest PASS checks="+checks);
    }
}
