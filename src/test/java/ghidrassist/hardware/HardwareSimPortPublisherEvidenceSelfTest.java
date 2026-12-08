package ghidrassist.hardware;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

public final class HardwareSimPortPublisherEvidenceSelfTest {
    private HardwareSimPortPublisherEvidenceSelfTest(){}
    private static int checks;
    private static void ok(boolean b,String why){checks++;if(!b)throw new AssertionError(why);}
    private static void denied(Runnable r,String why){
        boolean bad=false;try{r.run();}catch(IllegalArgumentException expected){bad=true;}
        ok(bad,why);
    }
    private static String e(){
        return "MC68332 USER'S MANUAL D-8\n"+
            "D.2.6 PORTE0/PORTE1 - Port E Data Register $YFFA11, $YFFA13\n"+
            "PORTE is an internal data latch that can be accessed at two locations. "+
            "PORTE can be read or written at any time. If a pin in I/O port E is "+
            "configured as an output, the corresponding bit value is driven out on "+
            "the pin. When a pin is configured for output, a read of PORTE returns "+
            "the latched bit value; when a pin is configured for input, a read returns "+
            "the pin logic level.\n"+
            "D.2.7 DDRE - Port E Data Direction Register $YFFA15\n"+
            "Bits in this register control the direction of the port E pin drivers when "+
            "pins are configured for I/O. Setting a bit configures the corresponding pin "+
            "as an output; clearing a bit configures the corresponding pin as an input. "+
            "This register can be read or written at any time.\n"+
            "D.2.8 PEPAR - Port E Pin Assignment Register $YFFA17\n"+
            "Bits in this register determine the function of port E pins. Setting a bit "+
            "assigns the corresponding pin to a bus control signal; clearing a bit assigns "+
            "the pin to I/O port E.\n"+
            "15 8 7 6 5 4 3 2 1 0 NOT USED PE7 PE6 PE5 PE4 PE3 PE2 PE1 PE0 RESET: U U U U U U U U "+
            "15 8 7 6 5 4 3 2 1 0 NOT USED DDE7 DDE6 DDE5 DDE4 DDE3 DDE2 DDE1 DDE0 RESET: 0 0 0 0 0 0 0 0 "+
            "15 8 7 6 5 4 3 2 1 0 NOT USED PEPA7 PEPA6 PEPA5 PEPA4 PEPA3 PEPA2 PEPA1 PEPA0 RESET: DATA8 DATA8 DATA8 DATA8 DATA8 DATA8 DATA8 DATA8 "+
            "Port E Pin Assignments PEPAR Bit Port E Signal Bus Control Signal "+
            "PEPA7 PE7 SIZ1 PEPA6 PE6 SIZ0 PEPA5 PE5 AS PEPA4 PE4 DS "+
            "PEPA3 PE3 RMC PEPA2 PE2 AVEC PEPA1 PE1 DSACK1 PEPA0 PE0 DSACK0";
    }
    private static String f(){
        return "MC68332 USER'S MANUAL D-9\n"+
            "D.2.9 PORTF0/PORTF1 - Port F Data Register $YFFA19, $YFFA1B\n"+
            "PORTF is an internal data latch that can be accessed at two locations. "+
            "It can be read or written at any time. If a pin in I/O port F is configured "+
            "as an output, the corresponding bit value is driven out on the pin. When a "+
            "pin is configured for output, a read of PORTF returns the latched bit value; "+
            "when a pin is configured for input, a read returns the pin logic level.\n"+
            "D.2.10 DDRF - Port F Data Direction Register $YFFA1D\n"+
            "Bits in this register control the direction of the port F pin drivers when "+
            "pins are configured for I/O. Setting a bit configures the corresponding pin "+
            "as an output; clearing a bit configures the corresponding pin as an input. "+
            "This register can be read or written at any time.\n"+
            "D.2.11 PFPAR - Port F Pin Assignment Register $YFFA1F\n"+
            "Bits in this register determine the function of port F pins. Setting a bit "+
            "assigns the corresponding pin to a control signal; clearing a bit assigns "+
            "the pin to port F.\n"+
            "15 8 7 6 5 4 3 2 1 0 NOT USED PF7 PF6 PF5 PF4 PF3 PF2 PF1 PF0 RESET: U U U U U U U U "+
            "15 8 7 6 5 4 3 2 1 0 NOT USED DDF7 DDF6 DDF5 DDF4 DDF3 DDF2 DDF1 DDF0 RESET: 0 0 0 0 0 0 0 0 "+
            "15 8 7 6 5 4 3 2 1 0 NOT USED PFPA7 PFPA6 PFPA5 PFPA4 PFPA3 PFPA2 PFPA1 PFPA0 RESET: DATA9 DATA9 DATA9 DATA9 DATA9 DATA9 DATA9 DATA9 "+
            "Port F Pin Assignments PFPAR Field Port F Signal Control Signal "+
            "PFPA7 PF7 IRQ7 PFPA6 PF6 IRQ6 PFPA5 PF5 IRQ5 PFPA4 PF4 IRQ4 "+
            "PFPA3 PF3 IRQ3 PFPA2 PF2 IRQ2 PFPA1 PF1 IRQ1 PFPA0 PF0 MODCLK";
    }
    public static void main(String[] args)throws Exception{
        var profile=HardwareProfiles.mc68332();
        var report=HardwareSimPortPublisherEvidence.inspect(
            profile,Map.of(222,e(),223,f()));
        ok(report.structuralMatch() && report.complete() &&
            report.semanticExcerpts().size()==6 &&
            report.assignmentExcerpts().size()==16 &&
            report.sourceUnits()==22,
            "six register semantics plus sixteen assignment rows");
        ok(report.semanticExcerpts().stream().allMatch(x->
                x.text().length()<=HardwareSimPortPublisherEvidence.MAX_EXCERPT_CHARS &&
                x.sha256().matches("[0-9a-f]{64}")),
            "semantic excerpts bounded and hashed");
        ok(report.assignmentExcerpts().get(0).text().equals("PEPA7 PE7 SIZ1") &&
            report.assignmentExcerpts().get(15).text().equals("PFPA0 PF0 MODCLK"),
            "assignment source rows retain field/pin/control association");
        ok(!HardwareSimPortPublisherPins.all22Match(report),
            "synthetic source shape cannot inherit frozen publisher excerpt equality");
        var missingMeaning=HardwareSimPortPublisherEvidence.inspect(profile,
            Map.of(222,e().replace("the pin to I/O port E.","different text"),
                   223,f()));
        ok(missingMeaning.structuralMatch() && !missingMeaning.complete(),
            "structural field source does not launder missing exact semantic excerpt");
        var generic=HardwareSimPortPublisherEvidence.inspect(
            HardwareProfiles.cpu32Family(),Map.of(222,e(),223,f()));
        ok(!generic.structuralMatch() && !generic.complete() &&
            generic.sourceUnits()==0,
            "generic CPU32 cannot inherit publisher excerpts");
        denied(()->HardwareSimPortPublisherEvidence.inspect(profile,
            Map.of(222,"x".repeat(HardwareSimPortFieldWitness.MAX_PAGE_CHARS+1),
                   223,f())),"oversized publisher page refused before hashing");
        if(args.length!=0 && args.length!=2)
            throw new IllegalArgumentException(
                "Expected optional publisher physical PDF pages 222 223");
        if(args.length==2){
            var publisher=HardwareSimPortPublisherEvidence.inspect(profile,
                Map.of(222,Files.readString(Path.of(args[0])),
                       223,Files.readString(Path.of(args[1]))));
            System.out.println("PORT_PUBLISHER_COUNTS structural="+
                publisher.structuralMatch()+" complete="+publisher.complete()+
                " semantics="+publisher.semanticExcerpts().size()+
                " assignments="+publisher.assignmentExcerpts().size());
            ok(publisher.structuralMatch() && publisher.complete() &&
                    publisher.sourceUnits()==22,
                "SHA-pinned publisher D-8/D-9 has all 22 honest source units");
            ok(HardwareSimPortPublisherPins.all22Match(publisher) &&
                    HardwareSimPortPublisherPins.semanticMatches(publisher)==6 &&
                    HardwareSimPortPublisherPins.assignmentMatches(publisher)==16,
                "all 22 frozen publisher excerpt pins match");
            for(var ex:publisher.semanticExcerpts())
                System.out.println("PORT_SEMANTIC_PIN_CANDIDATE "+ex.key()+
                    " PDF"+ex.physicalPage()+" "+ex.sha256()+" :: "+ex.text());
            for(var ex:publisher.assignmentExcerpts())
                System.out.println("PORT_ASSIGN_PIN_CANDIDATE "+ex.key()+
                    " PDF"+ex.physicalPage()+" "+ex.sha256()+" :: "+ex.text());
            System.out.println(
                "PINNED MC68332UM PORT PUBLISHER EXCERPTS PASS semantics=6 assignments=16");
        }
        System.out.println("HardwareSimPortPublisherEvidenceSelfTest PASS checks="+checks);
    }
}
