package ghidrassist.hardware;

import java.util.List;

public final class HardwareTpuGeometryEvidenceSelfTest {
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
        var report=HardwareTpuGeometryEvidence.inspect(HardwareProfiles.mc68332());
        ok(report.rows().size()==120,"20 TPU controls plus 100 parameter words");
        var first=report.row("TPUMCR");
        var last=report.row("TPU_CH15_P7");
        ok(first!=null && first.offset()==0xe00 && first.widthBits()==16 &&
            first.access()==HardwareProfiles.Access.SUPERVISOR &&
            first.sourcePage().contains("PDF page 244"),
            "TPUMCR geometry/source");
        ok(last!=null && last.offset()==0xffe && last.widthBits()==16 &&
            last.access()==HardwareProfiles.Access.UNKNOWN &&
            last.sourcePage().contains("PDF page 251"),
            "final parameter geometry/source");
        ok(report.row("HSQR0").access()==
                HardwareProfiles.Access.CONFIGURABLE_SUPERVISOR_USER &&
            report.row("CIER").access()==HardwareProfiles.Access.SUPERVISOR,
            "D-5 access classes retained");
        ok(report.row("TPU_CH13_P5")!=null &&
            report.row("TPU_CH13_P6")==null &&
            report.row("TPU_CH14_P7")!=null,
            "six-versus-eight conventional parameter words retained");
        ok(HardwareTpuGeometryEvidence.inspect(
                HardwareProfiles.cpu32Family()).rows().isEmpty(),
            "generic CPU32 publishes no MC68332 TPU geometry");
        ok(HardwareTpuGeometryEvidence.isTpuRegisterName("TPUMCR") &&
            HardwareTpuGeometryEvidence.isTpuRegisterName("TPU_CH15_P7") &&
            !HardwareTpuGeometryEvidence.isTpuRegisterName("QSMCR"),
            "canonical TPU register-name gate");
        rejects(()->new HardwareTpuGeometryEvidence.Report("CPU32",
            List.of(first)),"foreign report cannot inherit TPU rows");
        rejects(()->new HardwareTpuGeometryEvidence.Report("MC68332",
            List.of()),"selected MC68332 report must be complete");
        System.out.println("HardwareTpuGeometryEvidenceSelfTest PASS checks="+checks);
    }
}
