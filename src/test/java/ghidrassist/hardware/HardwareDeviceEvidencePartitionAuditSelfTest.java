package ghidrassist.hardware;

import java.lang.reflect.Modifier;
import java.util.Arrays;

public final class HardwareDeviceEvidencePartitionAuditSelfTest {
    private static int checks;
    private static void ok(boolean value,String why){
        checks++;if(!value)throw new AssertionError(why);
    }
    public static void main(String[] args) {
        ok(HardwareDeviceEvidencePartitionAudit.Row.class.getConstructors().length==0 &&
                Arrays.stream(
                    HardwareDeviceEvidencePartitionAudit.Row.class.getDeclaredConstructors())
                    .allMatch(ctor->Modifier.isPrivate(ctor.getModifiers())),
            "Derived device partition Row cannot be publicly constructed");
        ok(HardwareDeviceEvidencePartitionAudit.Report.class.getConstructors().length==0 &&
                Arrays.stream(
                    HardwareDeviceEvidencePartitionAudit.Report.class.getDeclaredConstructors())
                    .allMatch(ctor->Modifier.isPrivate(ctor.getModifiers())),
            "Derived device partition Report cannot be publicly constructed");
        var report=HardwareDeviceEvidencePartitionAudit.inspect(
            HardwareProfiles.mc68332());
        var repeated=HardwareDeviceEvidencePartitionAudit.inspect(
            HardwareProfiles.mc68332());
        ok(report.equals(repeated) && report.hashCode()==repeated.hashCode(),
            "Sealed device partition receipts preserve record-style value equality");
        ok(report.rows().size()==237,"all 237 modeled MC68332 registers partitioned");
        ok(report.count(HardwareDeviceEvidencePartitionAudit.Category.INITIALIZATION)==38,
            "38 initialization rows including TRAMBAR");
        ok(report.count(HardwareDeviceEvidencePartitionAudit.Category.READ_ONLY_STATUS)==1,
            "one RSR status row");
        ok(report.count(HardwareDeviceEvidencePartitionAudit.Category.WATCHDOG_SERVICE)==1,
            "one SWSR service row");
        ok(report.count(HardwareDeviceEvidencePartitionAudit.Category.CHIP_SELECT_PIN_ASSIGNMENT)==2,
            "two CSPAR rows");
        ok(report.count(HardwareDeviceEvidencePartitionAudit.Category.GEOMETRY_ONLY)==195,
            "195 geometry-only rows");
        ok(report.rows().stream().map(r->r.module()+"/"+r.register())
                .distinct().count()==237,
            "no duplicate device partition rows");
        ok(report.rows().stream().filter(r->r.module().equals("SIM")).count()==50,
            "50 SIM rows");
        ok(report.rows().stream().filter(r->r.module().equals("TPURAM")).count()==3,
            "3 TPURAM rows");
        ok(report.rows().stream().filter(r->r.module().equals("QSM")).count()==64,
            "64 QSM rows");
        ok(report.rows().stream().filter(r->r.module().equals("TPU")).count()==120,
            "120 TPU rows");
        ok(HardwareDeviceEvidencePartitionAudit.inspect(
                HardwareProfiles.cpu32Family()).rows().isEmpty(),
            "generic CPU32 publishes no MC68332 device partition");
        System.out.println("HardwareDeviceEvidencePartitionAuditSelfTest PASS checks="+checks);
    }
}
