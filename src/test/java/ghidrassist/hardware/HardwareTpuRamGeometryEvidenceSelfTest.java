package ghidrassist.hardware;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.List;

public final class HardwareTpuRamGeometryEvidenceSelfTest {
    private static HardwareTpuRamGeometryEvidence.Report forgedReport(String device,List<HardwareTpuRamGeometryEvidence.Row> rows) {
        try {
            var ctor=HardwareTpuRamGeometryEvidence.Report.class.getDeclaredConstructor(String.class,List.class);
            ctor.setAccessible(true);
            return ctor.newInstance(device,rows);
        } catch(InvocationTargetException wrapped) {
            if(wrapped.getCause() instanceof IllegalArgumentException bad)
                throw bad;
            throw new AssertionError(wrapped.getCause());
        } catch(ReflectiveOperationException failure) {
            throw new AssertionError(failure);
        }
    }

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
        ok(HardwareTpuRamGeometryEvidence.Report.class.getConstructors().length==0 &&
                Arrays.stream(HardwareTpuRamGeometryEvidence.Report.class.getDeclaredConstructors())
                    .allMatch(ctor->Modifier.isPrivate(ctor.getModifiers())),
            "Derived TpuRamGeometryEvidence Report cannot be publicly constructed");
        var report=HardwareTpuRamGeometryEvidence.inspect(HardwareProfiles.mc68332());
        var repeated=HardwareTpuRamGeometryEvidence.inspect(HardwareProfiles.mc68332());
        ok(report.equals(repeated) && report.hashCode()==repeated.hashCode(),
            "Sealed TpuRamGeometryEvidence reports preserve value equality");
        ok(report.rows().size()==3,"three TPURAM control rows");
        for(String name:List.of("TRAMMCR","TRAMTST","TRAMBAR")) {
            var row=report.row(name);
            ok(row!=null && row.widthBits()==16 &&
                row.access()==HardwareProfiles.Access.SUPERVISOR &&
                row.sourcePage().equals("D-16 (PDF page 230)"),
                name+" geometry/source");
        }
        ok(report.row("TRAMMCR").offset()==0xb00 &&
            report.row("TRAMTST").offset()==0xb02 &&
            report.row("TRAMBAR").offset()==0xb04,
            "TPURAM control offsets");
        ok(HardwareTpuRamGeometryEvidence.inspect(
                HardwareProfiles.cpu32Family()).rows().isEmpty(),
            "generic CPU32 publishes no MC68332 TPURAM geometry");
        ok(HardwareTpuRamGeometryEvidence.isTpuRamRegisterName("TRAMMCR") &&
            HardwareTpuRamGeometryEvidence.isTpuRamRegisterName("TRAMTST") &&
            HardwareTpuRamGeometryEvidence.isTpuRamRegisterName("TRAMBAR") &&
            !HardwareTpuRamGeometryEvidence.isTpuRamRegisterName("TPUMCR"),
            "canonical TPURAM name gate");
        rejects(()->forgedReport(
            "CPU32",List.of(report.row("TRAMMCR"))),
            "foreign report cannot inherit TPURAM rows");
        rejects(()->forgedReport(
            "MC68332",List.of()),"selected MC68332 view must be complete");
        System.out.println("HardwareTpuRamGeometryEvidenceSelfTest PASS checks="+checks);
    }
}
