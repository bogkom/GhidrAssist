package ghidrassist.hardware;

import java.util.List;

public final class HardwareQsmGeometryEvidenceSelfTest {
    private static int checks;
    private static void ok(boolean value,String why){
        checks++;if(!value)throw new AssertionError(why);
    }
    private static void rejects(Runnable action,String why){
        boolean rejected=false;
        try{action.run();}catch(IllegalArgumentException expected){rejected=true;}
        ok(rejected,why);
    }
    public static void main(String[] args) {
        var report=HardwareQsmGeometryEvidence.inspect(HardwareProfiles.mc68332());
        ok(report.rows().size()==64,"16 QSM registers plus 48 queue cells");
        var first=report.row("QSMCR");
        var last=report.row("CR15");
        ok(first!=null && first.offset()==0xc00 && first.widthBits()==16 &&
            first.access()==HardwareProfiles.Access.SUPERVISOR &&
            first.sourcePage().equals("D-18 (PDF page 232)"),
            "QSMCR geometry/source");
        ok(last!=null && last.offset()==0xd4f && last.widthBits()==8 &&
            last.access()==HardwareProfiles.Access.CONFIGURABLE_SUPERVISOR_USER &&
            last.sourcePage().equals("D-18 (PDF page 232)"),
            "final QSM queue byte geometry/source");
        ok(report.row("QILR").widthBits()==8 &&
            report.row("SCCR0").widthBits()==16 &&
            report.row("SPCR3").widthBits()==8 &&
            report.row("RR15").offset()==0xd1e &&
            report.row("TR15").offset()==0xd3e,
            "mixed-width D-4 geometry retained");
        ok(HardwareQsmGeometryEvidence.inspect(
                HardwareProfiles.cpu32Family()).rows().isEmpty(),
            "generic CPU32 publishes no MC68332 QSM geometry");
        ok(HardwareQsmGeometryEvidence.isQsmRegisterName("QSMCR") &&
            HardwareQsmGeometryEvidence.isQsmRegisterName("RR15") &&
            HardwareQsmGeometryEvidence.isQsmRegisterName("CR15") &&
            !HardwareQsmGeometryEvidence.isQsmRegisterName("TR16") &&
            !HardwareQsmGeometryEvidence.isQsmRegisterName("TPUMCR"),
            "canonical QSM name gate");
        rejects(()->new HardwareQsmGeometryEvidence.Report("CPU32",
            List.of(first)),"foreign report cannot inherit QSM rows");
        rejects(()->new HardwareQsmGeometryEvidence.Report("MC68332",
            List.of()),"selected MC68332 report must be complete");
        System.out.println("HardwareQsmGeometryEvidenceSelfTest PASS checks="+checks);
    }
}
