package ghidrassist.hardware;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

public final class HardwareSimPortFieldWitnessSelfTest {
    private HardwareSimPortFieldWitnessSelfTest(){}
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
            "Bits in this register control the direction. Setting a bit configures output; clearing a bit configures input.\n"+
            "D.2.8 PEPAR - Port E Pin Assignment Register $YFFA17\n"+
            "NOT USED PEPA7 PEPA6 PEPA5 PEPA4 PEPA3 PEPA2 PEPA1 PEPA0\n"+
            "Bits determine pin function. Port E Pin Assignments "+
            "SIZ1 SIZ0 AS DS RMC AVEC DSACK1 DSACK0";
    }
    private static String f(){
        return "MC68332 USER'S MANUAL D-9\n"+
            "D.2.9 PORTF0/PORTF1 - Port F Data Register $YFFA19, $YFFA1B\n"+
            "NOT USED PF7 PF6 PF5 PF4 PF3 PF2 PF1 PF0\n"+
            "PORTF is an internal data latch that can be read or written at any time.\n"+
            "D.2.10 DDRF - Port F Data Direction Register $YFFA1D\n"+
            "NOT USED DDF7 DDF6 DDF5 DDF4 DDF3 DDF2 DDF1 DDF0\n"+
            "Bits in this register control the direction. Setting a bit configures output; clearing a bit configures input.\n"+
            "D.2.11 PFPAR - Port F Pin Assignment Register $YFFA1F\n"+
            "NOT USED PFPA7 PFPA6 PFPA5 PFPA4 PFPA3 PFPA2 PFPA1 PFPA0\n"+
            "Bits determine pin function. Port F Pin Assignments "+
            "IRQ7 IRQ6 IRQ5 IRQ4 IRQ3 IRQ2 IRQ1 MODCLK";
    }
    public static void main(String[] args)throws Exception{
        var profile=HardwareProfiles.mc68332();
        var report=HardwareSimPortFieldWitness.inspect(profile,
            Map.of(222,e(),223,f()));
        ok(report.allEightRegistersMatch() && report.matched()==8,
            "all eight Port E/F register source candidates");
        ok(report.rows().stream().allMatch(x->
                x.state()==HardwareSimPortFieldWitness.State.MATCHED_SOURCE_CANDIDATE),
            "all synthetic structural source rows match");
        ok(report.markdown().contains("no physical pin level") &&
            report.markdown().contains("MODCLK"),
            "source report retains no-runtime pin/IRQ caveat");
        var noE=HardwareSimPortFieldWitness.inspect(profile,Map.of(223,f()));
        ok(noE.rows().stream().filter(x->
                x.reviewed().pageLabel().startsWith("D-8")).allMatch(x->
                x.state()==HardwareSimPortFieldWitness.State.PAGE_TEXT_MISSING),
            "missing D-8 cannot be borrowed from D-9");
        var badLabels=HardwareSimPortFieldWitness.inspect(profile,
            Map.of(222,e().replace("NOT USED PE7 PE6 PE5 PE4 PE3 PE2 PE1 PE0",
                    "NOT USED PE7 PE5 PE6 PE4 PE3 PE2 PE1 PE0"),223,f()));
        ok(badLabels.rows().stream().anyMatch(x->
                x.reviewed().register().equals("PORTE0") &&
                x.state()==HardwareSimPortFieldWitness.State.DIAGRAM_LABELS_MISSING),
            "reordered Port E bit labels refused");
        var badAssign=HardwareSimPortFieldWitness.inspect(profile,
            Map.of(222,e(),223,f().replace("IRQ7 IRQ6 IRQ5 IRQ4 IRQ3 IRQ2 IRQ1 MODCLK",
                "IRQ7 IRQ6 IRQ5 IRQ4 IRQ3 IRQ2 IRQ1 OTHER")));
        ok(badAssign.rows().stream().anyMatch(x->
                x.reviewed().register().equals("PFPAR") &&
                x.state()==HardwareSimPortFieldWitness.State.MEANING_OR_ASSIGNMENT_MISSING),
            "PFPAR MODCLK assignment token mandatory");
        ok(!HardwareSimPortFieldWitness.inspect(
                HardwareProfiles.cpu32Family(),Map.of(222,e(),223,f()))
                .allEightRegistersMatch(),
            "generic CPU32 cannot inherit MC68332 port fields");
        denied(()->HardwareSimPortFieldWitness.inspect(profile,
            Map.of(222,"x".repeat(HardwareSimPortFieldWitness.MAX_PAGE_CHARS+1))),
            "oversized extracted page refused before normalization");
        denied(()->HardwareSimPortFieldWitness.inspect(profile,
            Map.of(224,e())),"foreign physical folio key refused");
        if(args.length!=0 && args.length!=2)
            throw new IllegalArgumentException(
                "Expected optional publisher physical PDF pages 222 223");
        if(args.length==2){
            var publisher=HardwareSimPortFieldWitness.inspect(profile,
                Map.of(222,Files.readString(Path.of(args[0])),
                       223,Files.readString(Path.of(args[1]))));
            ok(publisher.allEightRegistersMatch(),
                "SHA-pinned publisher D-8/D-9 all eight port register sources");
            System.out.println(
                "PINNED MC68332UM PORT E/F D-8/D-9 SOURCE PASS registers=8 fields=64");
        }
        System.out.println("HardwareSimPortFieldWitnessSelfTest PASS checks="+checks);
    }
}
