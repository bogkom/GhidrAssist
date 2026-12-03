package ghidrassist.hardware;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Independent synthetic table controls and official publisher CI. */
public final class HardwareTpuTableWitnessSelfTest {
    private static int checks;
    private static void ok(boolean b,String why){
        checks++;if(!b)throw new AssertionError(why);
    }
    private static void refuses(Runnable task,String why){
        boolean rejected=false;
        try{task.run();}catch(IllegalArgumentException expected){rejected=true;}
        ok(rejected,why);
    }
    private static final String REG="""
        D-30
        Table D-5 TPU Address Map
        S $YFFE00 Configuration (TPUMCR)
        S $YFFE02 Test (TCR)
        S $YFFE04 Development control (DSCR)
        S $YFFE06 Development status (DSSR)
        S $YFFE08 Interrupt configuration (TICR)
        S $YFFE0A Interrupt enable (CIER)
        S $YFFE0C Function 0 (CFSR0)
        S $YFFE0E Function 1 (CFSR1)
        S $YFFE10 Function 2 (CFSR2)
        S $YFFE12 Function 3 (CFSR3)
        S/U $YFFE14 Sequence 0 (HSQR0)
        S/U $YFFE16 Sequence 1 (HSQR1)
        S/U $YFFE18 Service 0 (HSRR0)
        S/U $YFFE1A Service 1 (HSRR1)
        S $YFFE1C Priority 0 (CPR0)
        S $YFFE1E Priority 1 (CPR1)
        S $YFFE20 Interrupt status (CISR)
        S $YFFE22 Link (LR)
        S $YFFE24 Grant latch (SGLR)
        S $YFFE26 Channel number (DCNR)
        Y = M111, mapping.
        D.5.1 TPUMCR
        """;
    private static String ram(){
        var out=new StringBuilder("D-37\nTable D-6 Parameter RAM Address Map\n");
        for(int ch=0;ch<16;ch++){
            out.append(ch).append(" $YFFF##");
            for(int p=0;p<8;p++)out.append(" ").append(
                ch<14&&p>=6?"—":String.format(Locale.ROOT,"%02X",ch*16+2*p));
            out.append('\n');
        }
        return out.append("Y = M111, mapping.\n").toString();
    }
    private static HardwareTpuTableWitness.Report inspect(String regs,String params){
        return HardwareTpuTableWitness.inspect(HardwareProfiles.mc68332(),
            Map.of(244,regs,251,params));
    }
    private static HardwareTpuTableWitness.Row row(HardwareTpuTableWitness.Report r,String name){
        return r.rows().stream().filter(x->x.name().equals(name)).findFirst().orElseThrow();
    }
    public static void main(String[] args)throws Exception{
        var all=inspect(REG,ram());
        ok(all.complete()&&all.matched()==120,"20 control registers and 100 parameter entries");
        ok(row(all,"LR").offset()==0xe22 && row(all,"DCNR").offset()==0xe26,
            "Short LR name and final register match");
        ok(row(all,"HSQR0").access()==HardwareProfiles.Access.CONFIGURABLE_SUPERVISOR_USER &&
            row(all,"CIER").access()==HardwareProfiles.Access.SUPERVISOR,
            "Access classes not conflated");
        ok(row(all,"TPU_CH13_P5").offset()==0xfda &&
            row(all,"TPU_CH14_P7").offset()==0xfee &&
            row(all,"TPU_CH15_P7").offset()==0xffe,
            "Six versus eight conventional parameter words, exact endpoints");
        var profile=HardwareProfiles.mc68332();
        for(int ch=0;ch<14;ch++)for(int p=6;p<8;p++)
            ok(profile.register("TPU_CH"+ch+"_P"+p)==null,
                "Unassigned words are not falsely named as standard channel parameters");
        for(var r:all.rows()){
            var reg=profile.register(r.name());
            ok(reg.fields.isEmpty()&&reg.resetValue==null&&
                reg.writePolicy==HardwareProfiles.WritePolicy.UNKNOWN,
                "Geometry source does not prove field/reset/write behavior");
            if(r.physicalPage()==251)ok(reg.access==HardwareProfiles.Access.UNKNOWN,
                "Table D-6 does not establish per-word privilege");
        }
        ok(inspect(REG.replace("S/U $YFFE14","S $YFFE14"),ram()).matched()==119,
            "Wrong access invalidates a register");
        ok(inspect(REG.replace("(LR)","(SLR)"),ram()).matched()==119,
            "Exact short name, not substring");
        ok(inspect(REG,ram().replace("00 02 04 06 08 0A — —","00 02 04 06 08 0A 0C —")).matched()==114,
            "Unexpected assignment invalidates six conventional entries");
        ok(inspect(REG,ram().replace("E0 E2 E4 E6 E8 EA EC EE","E0 E2 E4 E6 E8 EA EC EF")).matched()==112,
            "Incorrect final word invalidates eight channel entries");
        ok(inspect(REG,ram().replace("F0 F2 F4 F6 F8 FA FC FE","F0 F4 F2 F6 F8 FA FC FE")).matched()==112,
            "Reordered parameter offsets rejected");
        ok(inspect(ram(),REG).matched()==0,"Physical source pages not interchangeable");
        ok(HardwareTpuTableWitness.inspect(profile,Map.of(244,REG)).matched()==20,
            "Missing RAM table retains only independently matched registers");
        ok(HardwareTpuTableWitness.inspect(HardwareProfiles.cpu32Family(),
            Map.of(244,REG,251,ram())).rows().isEmpty(),"Generic CPU32 has no TPU sources");
        refuses(()->inspect(REG.replace("Y = M111","S $YFFE22 Link (LR)\nY = M111"),ram()),
            "Duplicate register address refused");
        refuses(()->inspect(REG,ram().replace("Y = M111","0 $YFFF## 00 02 04 06 08 0A — —\nY = M111")),
            "Duplicate channel refused");
        refuses(()->HardwareTpuTableWitness.inspect(profile,Map.of(250,ram())),
            "Wrong physical page refused");
        refuses(()->inspect("X".repeat(HardwareTpuTableWitness.MAX_PAGE_CHARS+1),ram()),
            "Page bound enforced");
        refuses(()->new HardwareTpuTableWitness.Report("MC68332",List.of()),
            "Incomplete public report refused");
        var wrong=new ArrayList<>(all.rows());wrong.set(0,all.rows().get(1));
        refuses(()->new HardwareTpuTableWitness.Report("MC68332",wrong),
            "Public report cannot duplicate source identity");
        if(args.length!=0&&args.length!=2)throw new IllegalArgumentException("Expected PDF 244/251 text");
        if(args.length==2){
            var official=inspect(Files.readString(Path.of(args[0])),Files.readString(Path.of(args[1])));
            if(!official.complete())for(var r:official.rows())
                if(r.state()!=HardwareTpuTableWitness.State.MATCHED)
                    System.out.println("TPU "+r.name()+" "+r.state());
            ok(official.complete(),"Publisher D-5/D-6 confirms 120 entries");
            System.out.println("PINNED MC68332UM TPU SOURCE PASS: 120/120 conventional entries");
        }
        System.out.println("HardwareTpuTableWitnessSelfTest PASS checks="+checks);
    }
}
