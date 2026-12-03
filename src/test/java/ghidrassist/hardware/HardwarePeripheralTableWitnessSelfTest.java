package ghidrassist.hardware;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

/** Deterministic independent D-3/D-4 table and queue geometry controls. */
public final class HardwarePeripheralTableWitnessSelfTest {
    private static int checks;
    private static void ok(boolean b,String why){
        checks++;if(!b)throw new AssertionError(why);
    }
    private static void refuses(Runnable task,String why){
        boolean rejected=false;
        try{task.run();}catch(IllegalArgumentException expected){rejected=true;}
        ok(rejected,why);
    }
    private static final String TP="""
        D-16
        Table D-3 TPURAM Address Map
        S $YFFB00 (TRAMMCR)
        S $YFFB02 (TRAMTST)
        S $YFFB04 (TRAMBAR)
        S $YFFB06 NOT USED
        Y = M111, mapping (MM).
        D.3.1 TRAMMCR $YFFB00
        """;
    private static final String QS="""
        D-18
        Table D-4 QSM Address Map
        S $YFFC00 (QSMCR)
        S $YFFC02 (QTEST)
        S $YFFC04 (QILR) (QIVR)
        S/U $YFFC06 NOT USED
        S/U $YFFC08 (SCCR0)
        S/U $YFFC0A (SCCR1)
        S/U $YFFC0C (SCSR)
        S/U $YFFC0E (SCDR)
        S/U $YFFC10 NOT USED
        S/U $YFFC12 NOT USED
        S/U $YFFC14 NOT USED (PORTQS)
        S/U $YFFC16 (PQSPAR) (DDRQS)
        S/U $YFFC18 (SPCR0)
        S/U $YFFC1A (SPCR1)
        S/U $YFFC1C (SPCR2)
        S/U $YFFC1E (SPCR3) (SPSR)
        S/U $YFFC20–
            $YFFCFF NOT USED
        S/U $YFFD00– (RR[0:F])
        QUEUE RAM $YFFD1F
        S/U $YFFD20–
        QUEUE RAM $YFFD3F (TR[0:F])
        S/U
        QUEUE RAM $YFFD40– (CR[0:F])
            $YFFD4F
        Y = M111, mapping (MM).
        D.4.1 QSMCR $YFFC00
        """;
    private static HardwarePeripheralTableWitness.Report inspect(String tp,String qs){
        return HardwarePeripheralTableWitness.inspect(HardwareProfiles.mc68332(),
            Map.of(230,tp,232,qs));
    }
    private static HardwarePeripheralTableWitness.Row row(
            HardwarePeripheralTableWitness.Report report,String name){
        return report.rows().stream().filter(r->r.name().equals(name)).findFirst().orElseThrow();
    }
    public static void main(String[] args)throws Exception{
        var all=inspect(TP,QS);
        ok(all.complete() && all.matched()==67 && all.rows().size()==67,
            "Three TPURAM, sixteen QSM and 48 queue entries");
        ok(row(all,"QILR").offset()==0xc04 && row(all,"QIVR").offset()==0xc05 &&
            row(all,"QILR").width()==8 && row(all,"QIVR").width()==8 &&
            row(all,"PQSPAR").offset()==0xc16 && row(all,"DDRQS").offset()==0xc17 &&
            row(all,"SPCR3").offset()==0xc1e && row(all,"SPSR").offset()==0xc1f,
            "Split high/low byte positions retained");
        ok(row(all,"RR15").offset()==0xd1e && row(all,"RR15").width()==16 &&
            row(all,"TR15").offset()==0xd3e && row(all,"TR15").width()==16 &&
            row(all,"CR15").offset()==0xd4f && row(all,"CR15").width()==8,
            "Inclusive byte endpoints determine queue element geometry");
        ok(inspect(TP,QS.replace("(QILR) (QIVR)","(QIVR) (QILR)")).matched()==65,
            "Wrong byte order fails both entries");
        ok(inspect(TP,QS.replace("NOT USED (PORTQS)","(PORTQS) NOT USED")).matched()==66,
            "Port low-byte cannot be moved to upper byte");
        ok(inspect(TP,QS.replace("S/U $YFFC18","S $YFFC18")).matched()==66,
            "Wrong source privilege cannot verify SPI word");
        ok(inspect(TP,QS.replace("$YFFD1F","$YFFD1E")).matched()==51,
            "Wrong queue endpoint invalidates all sixteen derived entries");
        ok(inspect(TP,QS.replace("(RR[0:F])","(TR[0:F])")).matched()==51,
            "Wrong queue family invalidates all sixteen entries");
        ok(inspect(TP,QS.replace("(SCCR0)","(NOT_SCCR0)")).matched()==66,
            "Name substrings do not prove row identity");
        ok(inspect(QS,TP).matched()==0,"Source folios are not interchangeable");
        ok(HardwarePeripheralTableWitness.inspect(HardwareProfiles.mc68332(),
            Map.of(230,TP)).matched()==3,"Missing QSM folio remains unverified");
        ok(HardwarePeripheralTableWitness.inspect(HardwareProfiles.cpu32Family(),
            Map.of(230,TP,232,QS)).rows().isEmpty(),"Generic CPU32 has no device sources");
        refuses(()->inspect(TP,QS.replace("D.4.1 QSMCR","S $YFFC00 (QSMCR)\nD.4.1 QSMCR")),
            "Duplicate source row refused");
        refuses(()->HardwarePeripheralTableWitness.inspect(HardwareProfiles.mc68332(),
            Map.of(231,QS)),"Physical page 231 is not D-18");
        refuses(()->inspect("X".repeat(HardwarePeripheralTableWitness.MAX_PAGE_CHARS+1),QS),
            "Oversize page refused");
        refuses(()->new HardwarePeripheralTableWitness.Report("MC68332",List.of()),
            "Incomplete public report refused");
        var profile=HardwareProfiles.mc68332();
        for(var r:all.rows()){
            var reg=profile.register(r.name());
            ok(reg.fields.isEmpty() && reg.resetValue==null &&
                reg.writePolicy==HardwareProfiles.WritePolicy.UNKNOWN,
                "Address source does not establish field/reset/write behavior");
        }
        if(args.length!=0 && args.length!=2)
            throw new IllegalArgumentException("Expected SHA-verified physical PDF 230/232 text");
        if(args.length==2){
            var official=inspect(Files.readString(Path.of(args[0])),Files.readString(Path.of(args[1])));
            if(!official.complete())for(var r:official.rows())
                if(r.state()!=HardwarePeripheralTableWitness.State.MATCHED)
                    System.out.println("PERIPHERAL "+r.name()+" "+r.state());
            ok(official.complete(),"Publisher D-3/D-4 must verify all 67 entries");
            System.out.println("PINNED MC68332UM TPURAM/QSM SOURCE PASS: 67/67");
        }
        System.out.println("HardwarePeripheralTableWitnessSelfTest PASS checks="+checks);
    }
}
