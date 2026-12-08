package ghidrassist.hardware;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

public final class HardwareSimResetStatusWitnessSelfTest {
    private HardwareSimResetStatusWitnessSelfTest(){}
    private static int checks;
    private static void ok(boolean b,String why){checks++;if(!b)throw new AssertionError(why);}
    private static void refuses(Runnable r,String why){
        boolean bad=false;try{r.run();}catch(IllegalArgumentException expected){bad=true;}
        ok(bad,why);
    }
    private static String page(){
        return "MC68332 USER'S MANUAL D-7\n"+
            "D.2.4 RSR - Reset Status Register $YFFA07\n"+
            "15 8 7 6 5 4 3 2 1 0\n"+
            "NOT USED EXT POW SW HLT 0 LOC SYS TST\n"+
            "EXT - External Reset\nReset caused by an external signal.\n"+
            "POW - Power-Up Reset\nReset caused by the power-up reset circuit.\n"+
            "SW - Software Watchdog Reset\nReset caused by the software watchdog circuit.\n"+
            "HLT - Halt Monitor Reset\nReset caused by the halt monitor.\n"+
            "LOC - Loss of Clock Reset\nReset caused by loss of clock frequency reference.\n"+
            "SYS - System Reset\nReset caused by a RESET instruction.\n"+
            "TST - Test Submodule Reset\nUsed during system test only.\n"+
            "D.2.5 SIMTRE - System Integration Test Register";
    }
    private static List<HardwareSimResetStatusWitness.Claim> claims(){
        var r=HardwareProfiles.mc68332().register("RSR");
        return r.fields.stream().map(f->new HardwareSimResetStatusWitness.Claim(
            f.name,Integer.toUnsignedLong(f.mask),r.offset,r.widthBits,
            f.sourcePage,r.writePolicy)).toList();
    }
    public static void main(String[] args)throws Exception{
        var profile=HardwareProfiles.mc68332();
        var good=HardwareSimResetStatusWitness.inspect(profile,Map.of(221,page()));
        ok(good.allSevenCandidatesMatch() && good.rows().size()==7,
            "seven RSR source candidates");
        ok(good.rows().stream().allMatch(r->
                r.state()==HardwareSimResetStatusWitness.State.MATCHED_TEXT_CANDIDATE &&
                r.excerptSha256()!=null),
            "all synthetic RSR excerpts bounded and hashed");
        ok(good.markdown().contains("reset-cause status only") &&
            good.markdown().contains("writes have no effect"),
            "source report does not imply runtime reset cause");
        var changed=new java.util.ArrayList<>(claims());
        var first=changed.get(0);
        changed.set(0,new HardwareSimResetStatusWitness.Claim(
            first.field(),0x40,first.offset(),first.widthBits(),
            first.pageLabel(),first.writePolicy()));
        var wrongMask=HardwareSimResetStatusWitness.compareClaims(
            "MC68332",changed,Map.of(221,page()));
        ok(wrongMask.rows().get(0).state()==
            HardwareSimResetStatusWitness.State.MASK_WIDTH_OFFSET_OR_POLICY_DIFFERENT,
            "mask drift refused");
        changed=new java.util.ArrayList<>(claims());
        first=changed.get(0);
        changed.set(0,new HardwareSimResetStatusWitness.Claim(
            first.field(),first.mask(),first.offset(),first.widthBits(),
            first.pageLabel(),HardwareProfiles.WritePolicy.READ_WRITE));
        ok(HardwareSimResetStatusWitness.compareClaims("MC68332",changed,
            Map.of(221,page())).rows().get(0).state()==
            HardwareSimResetStatusWitness.State.MASK_WIDTH_OFFSET_OR_POLICY_DIFFERENT,
            "RSR write policy must remain read-only");
        String noDiagram=page().replace("NOT USED EXT POW SW HLT 0 LOC SYS TST","NOT USED");
        ok(HardwareSimResetStatusWitness.inspect(profile,Map.of(221,noDiagram))
            .rows().stream().allMatch(r->r.state()==
                HardwareSimResetStatusWitness.State.DIAGRAM_LABELS_MISSING),
            "diagram identity mandatory");
        String noSys=page().replace("Reset caused by a RESET instruction.","different text");
        ok(HardwareSimResetStatusWitness.inspect(profile,Map.of(221,noSys))
            .rows().stream().anyMatch(r->r.reviewed().field().equals("SYS") &&
                r.state()==HardwareSimResetStatusWitness.State.MEANING_TOKEN_NOT_NEAR_HEADING),
            "SYS semantic token mandatory");
        ok(!HardwareSimResetStatusWitness.inspect(
            HardwareProfiles.cpu32Family(),Map.of(221,page()))
            .allSevenCandidatesMatch(),
            "generic CPU32 cannot inherit MC68332 RSR citations");
        refuses(()->HardwareSimResetStatusWitness.compareClaims(
            "MC68332",claims(),Map.of(221,"x".repeat(
                HardwareSimResetStatusWitness.MAX_PAGE_CHARS+1))),
            "oversized page refused");
        var duplicate=new java.util.ArrayList<>(claims());duplicate.add(claims().get(0));
        refuses(()->HardwareSimResetStatusWitness.compareClaims(
            "MC68332",duplicate,Map.of(221,page())),
            "duplicate field claim refused");
        if(args.length!=0 && args.length!=1)
            throw new IllegalArgumentException("Expected optional physical PDF page 221");
        if(args.length==1){
            var publisher=HardwareSimResetStatusWitness.inspect(profile,
                Map.of(221,Files.readString(Path.of(args[0]))));
            ok(publisher.allSevenCandidatesMatch(),
                "SHA-pinned publisher D-7 all seven RSR source candidates");
            ok(HardwareSimResetStatusPublisherPins.allSevenMatch(publisher),
                "all seven frozen publisher excerpt pins match");
            for(var row:publisher.rows())
                System.out.println("PINNED_RSR_FIELD "+row.reviewed().field()+
                    " mask=0x"+Long.toHexString(row.reviewed().mask())+
                    " excerptSHA256="+row.excerptSha256());
            System.out.println("PINNED MC68332UM RSR D-7 SOURCE PASS fields=7");
        }
        System.out.println("HardwareSimResetStatusWitnessSelfTest PASS checks="+checks);
    }
}
