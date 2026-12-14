package ghidrassist.hardware;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.List;

public final class HardwareSimAuxGeometryEvidenceSelfTest {
    private static HardwareSimAuxGeometryEvidence.Report forgedReport(String device,List<HardwareSimAuxGeometryEvidence.Row> rows) {
        try {
            var ctor=HardwareSimAuxGeometryEvidence.Report.class.getDeclaredConstructor(String.class,List.class);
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
        ok(HardwareSimAuxGeometryEvidence.Report.class.getConstructors().length==0 &&
                Arrays.stream(HardwareSimAuxGeometryEvidence.Report.class.getDeclaredConstructors())
                    .allMatch(ctor->Modifier.isPrivate(ctor.getModifiers())),
            "Derived SimAuxGeometryEvidence Report cannot be publicly constructed");
        var report=HardwareSimAuxGeometryEvidence.inspect(HardwareProfiles.mc68332());
        var repeated=HardwareSimAuxGeometryEvidence.inspect(HardwareProfiles.mc68332());
        ok(report.equals(repeated) && report.hashCode()==repeated.hashCode(),
            "Sealed SimAuxGeometryEvidence reports preserve value equality");
        ok(report.rows().size()==HardwareSimAuxGeometryEvidence.EXPECTED_ROWS,
            "all nine D-2 auxiliary SIM rows retained");
        ok(report.row("SIMTR").offset()==0xa02 &&
            report.row("SIMTR").widthBits()==16 &&
            report.row("SIMTR").access()==HardwareProfiles.Access.SUPERVISOR,
            "SIMTR geometry");
        ok(report.row("DREG").offset()==0xa3a &&
            report.row("DREG").access()==
                HardwareProfiles.Access.CONFIGURABLE_SUPERVISOR_USER &&
            report.row("PORTC").offset()==0xa41 &&
            report.row("PORTC").widthBits()==8,
            "mixed-width/access auxiliary geometry");
        ok(report.rows().stream().allMatch(r->
                r.sourcePage().equals("D-4 (PDF page 218)")),
            "all auxiliary rows retain the reviewed Table D-2 physical page");
        ok(HardwareSimAuxGeometryEvidence.inspect(
                HardwareProfiles.cpu32Family()).rows().isEmpty(),
            "generic CPU32 publishes no MC68332 auxiliary SIM geometry");
        ok(HardwareSimAuxGeometryEvidence.isSimAuxRegisterName("SIMTR") &&
            HardwareSimAuxGeometryEvidence.isSimAuxRegisterName("PORTC") &&
            !HardwareSimAuxGeometryEvidence.isSimAuxRegisterName("SIMCR") &&
            !HardwareSimAuxGeometryEvidence.isSimAuxRegisterName("CSPAR0"),
            "auxiliary SIM name gate remains narrow");
        rejects(()->forgedReport("CPU32",
            List.of(report.row("SIMTR"))),
            "foreign report cannot inherit MC68332 auxiliary rows");
        rejects(()->forgedReport("MC68332",
            List.of()),"selected MC68332 report must be complete");
        System.out.println("HardwareSimAuxGeometryEvidenceSelfTest PASS checks="+checks);
    }
}
