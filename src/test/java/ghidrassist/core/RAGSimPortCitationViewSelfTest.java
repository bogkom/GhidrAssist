package ghidrassist.core;

import ghidrassist.hardware.HardwareBitfieldSourceLedger;
import java.util.Map;

public final class RAGSimPortCitationViewSelfTest {
    private RAGSimPortCitationViewSelfTest(){}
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
    private static String e(){
        return "MC68332 USER'S MANUAL D-8\n"+
            "D.2.6 PORTE0/PORTE1 - Port E Data Register $YFFA11, $YFFA13\n"+
            "NOT USED PE7 PE6 PE5 PE4 PE3 PE2 PE1 PE0\n"+
            "PORTE is an internal data latch that can be accessed at two locations. "+
            "PORTE can be read or written at any time. If a pin in I/O port E is "+
            "configured as an output, a deliberately synthetic value is driven out on "+
            "the pin. When a pin is configured for output, a read of PORTE returns "+
            "the latched bit value; when a pin is configured for input, a read returns "+
            "the pin logic level.\n"+
            "D.2.7 DDRE - Port E Data Direction Register $YFFA15\n"+
            "NOT USED DDE7 DDE6 DDE5 DDE4 DDE3 DDE2 DDE1 DDE0\n"+
            "Bits in this register control the direction of the port E pin drivers when "+
            "pins are configured for I/O. Setting a bit configures the corresponding pin "+
            "as an output; clearing a bit configures the corresponding pin as an input. "+
            "This register can be read or written at any time.\n"+
            "D.2.8 PEPAR - Port E Pin Assignment Register $YFFA17\n"+
            "NOT USED PEPA7 PEPA6 PEPA5 PEPA4 PEPA3 PEPA2 PEPA1 PEPA0\n"+
            "Bits in this register determine the function of port E pins. Setting a bit "+
            "assigns the corresponding pin to a bus control signal; clearing a bit assigns "+
            "the pin to I/O port E. Port E Pin Assignments "+
            "PEPA7 PE7 SIZ1 PEPA6 PE6 SIZ0 PEPA5 PE5 AS PEPA4 PE4 DS "+
            "PEPA3 PE3 RMC PEPA2 PE2 AVEC PEPA1 PE1 DSACK1 PEPA0 PE0 DSACK0";
    }
    private static String f(){
        return "MC68332 USER'S MANUAL D-9\n"+
            "D.2.9 PORTF0/PORTF1 - Port F Data Register $YFFA19, $YFFA1B\n"+
            "NOT USED PF7 PF6 PF5 PF4 PF3 PF2 PF1 PF0\n"+
            "PORTF is an internal data latch that can be accessed at two locations. "+
            "It can be read or written at any time. If a pin in I/O port F is configured "+
            "as an output, a deliberately synthetic value is driven out on the pin. When a "+
            "pin is configured for output, a read of PORTF returns the latched bit value; "+
            "when a pin is configured for input, a read returns the pin logic level.\n"+
            "D.2.10 DDRF - Port F Data Direction Register $YFFA1D\n"+
            "NOT USED DDF7 DDF6 DDF5 DDF4 DDF3 DDF2 DDF1 DDF0\n"+
            "Bits in this register control the direction of the port F pin drivers when "+
            "pins are configured for I/O. Setting a bit configures the corresponding pin "+
            "as an output; clearing a bit configures the corresponding pin as an input. "+
            "This register can be read or written at any time.\n"+
            "D.2.11 PFPAR - Port F Pin Assignment Register $YFFA1F\n"+
            "NOT USED PFPA7 PFPA6 PFPA5 PFPA4 PFPA3 PFPA2 PFPA1 PFPA0\n"+
            "Bits in this register determine the function of port F pins. Setting a bit "+
            "assigns the corresponding pin to a control signal; clearing a bit assigns "+
            "the pin to port F. Port F Pin Assignments "+
            "PFPA7 PF7 IRQ7 PFPA6 PF6 IRQ6 PFPA5 PF5 IRQ5 PFPA4 PF4 IRQ4 "+
            "PFPA3 PF3 IRQ3 PFPA2 PF2 IRQ2 PFPA1 PF1 IRQ1 PFPA0 PF0 MODCLK";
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
            pe.contains("ALL_22_REVIEWED_TEXT_CANDIDATES: true") &&
            pe.contains("ALL_22_PINNED_PUBLISHER_EXCERPTS: false") &&
            pe.contains("REGISTER_SEMANTIC_SOURCE_KEY: PEPAR") &&
            pe.contains("FIELD: PEPA7 MASK: 0x80") &&
            pe.contains("1=SIZ1") &&
            pe.contains("ASSIGNMENT_MATCHES_PINNED_EXCERPT: true") &&
            pe.contains("FIELD: PEPA0 MASK: 0x1") &&
            pe.contains("1=DSACK0") &&
            pe.contains("INDEXED_TEXT_NOT_CURRENT_FILE_AUTHENTICATION") &&
            pe.contains("No physical pin level"),
            "PEPAR indexed view separates shared semantics, assignment pins and authentication");
        var pf0=RAGSimPortCitationView.render(
            "MC68332","MC68332UM.pdf","PFPAR","pfpa0",pages());
        ok(pf0.contains("FIELD: PFPA0 MASK: 0x1") &&
            pf0.contains("1=MODCLK") &&
            pf0.contains("ASSIGNMENT_PINNED_PUBLISHER_EXCERPT_SHA256: "+
                "f28059e35f42ea83797988f52f53ae7978ebd6c8b1735021ecdd74e140055192") &&
            !pf0.contains("FIELD: PFPA7"),
            "single PFPAR field selection retains exact assignment pin");
        var ddre=RAGSimPortCitationView.render(
            "MC68332","MC68332UM.pdf","DDRE","DDE7",pages());
        ok(ddre.contains("FIELD: DDE7 MASK: 0x80") &&
            ddre.contains("1=output, 0=input") &&
            ddre.contains("FIELD_TEXT_SCOPE: REGISTER_LEVEL_SEMANTIC_PLUS_STRUCTURAL_MASK") &&
            !ddre.contains("ASSIGNMENT_INDEXED_EXCERPT_SHA256"),
            "DDRE field uses register-level prose, not invented per-bit excerpt");
        var incomplete=Map.of(
            222,new RAGIndexedPdfPageEvidence.Page(
                222,e().replace("This register can be read or written at any time.",
                    "Different terminal sentence."),
                HardwareBitfieldSourceLedger.MC68332_PUBLIC_PDF_SHA256,
                "/isolated/MC68332UM.pdf","isolated",1),
            223,pages().get(223));
        denied(()->RAGSimPortCitationView.render(
            "MC68332","MC68332UM.pdf","DDRE",null,incomplete),
            "incomplete indexed semantic source refused");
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
