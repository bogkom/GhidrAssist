package ghidrassist.hardware;

import java.lang.reflect.Modifier;
import java.util.Arrays;

public final class HardwareSimEvidencePartitionAuditSelfTest {
    private static int checks;
    private static void ok(boolean value,String why){
        checks++;if(!value)throw new AssertionError(why);
    }
    public static void main(String[] args) {
        ok(HardwareSimEvidencePartitionAudit.Row.class.getConstructors().length==0 &&
                Arrays.stream(
                    HardwareSimEvidencePartitionAudit.Row.class.getDeclaredConstructors())
                    .allMatch(ctor->Modifier.isPrivate(ctor.getModifiers())),
            "Derived SIM partition Row cannot be publicly constructed");
        ok(HardwareSimEvidencePartitionAudit.Report.class.getConstructors().length==0 &&
                Arrays.stream(
                    HardwareSimEvidencePartitionAudit.Report.class.getDeclaredConstructors())
                    .allMatch(ctor->Modifier.isPrivate(ctor.getModifiers())),
            "Derived SIM partition Report cannot be publicly constructed");
        var report=HardwareSimEvidencePartitionAudit.inspect(
            HardwareProfiles.mc68332());
        var repeated=HardwareSimEvidencePartitionAudit.inspect(
            HardwareProfiles.mc68332());
        ok(report.equals(repeated) && report.hashCode()==repeated.hashCode(),
            "Sealed SIM partition receipts preserve record-style value equality");
        ok(report.rows().size()==50,"all 50 modeled SIM rows partitioned");
        ok(report.count(HardwareSimEvidencePartitionAudit.Category.INITIALIZATION)==37,
            "37 initialization rows");
        ok(report.count(HardwareSimEvidencePartitionAudit.Category.READ_ONLY_STATUS)==1,
            "one RSR status row");
        ok(report.count(HardwareSimEvidencePartitionAudit.Category.WATCHDOG_SERVICE)==1,
            "one SWSR service row");
        ok(report.count(HardwareSimEvidencePartitionAudit.Category.CHIP_SELECT_PIN_ASSIGNMENT)==2,
            "two CSPAR rows");
        ok(report.count(HardwareSimEvidencePartitionAudit.Category.GEOMETRY_ONLY)==9,
            "nine auxiliary geometry rows");
        ok(report.rows().stream().map(HardwareSimEvidencePartitionAudit.Row::register)
                .distinct().count()==50,
            "no duplicate SIM partition rows");
        ok(HardwareSimEvidencePartitionAudit.inspect(
                HardwareProfiles.cpu32Family()).rows().isEmpty(),
            "generic CPU32 publishes no MC68332 partition");
        System.out.println("HardwareSimEvidencePartitionAuditSelfTest PASS checks="+checks);
    }
}
