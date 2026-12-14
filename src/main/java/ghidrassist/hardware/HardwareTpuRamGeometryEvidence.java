package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.List;

/**
 * Canonical read-only MC68332 TPURAM control-register geometry.
 *
 * Geometry only: no TPURAM bitfields, reset values, active base, test mode,
 * execution, or live RAM contents/state are inferred.
 */
public final class HardwareTpuRamGeometryEvidence {
    private HardwareTpuRamGeometryEvidence() {}

    public static final int EXPECTED_ROWS=3;
    private static final String SOURCE_PAGE="D-16 (PDF page 230)";

    public record Row(String name,int offset,int widthBits,
            HardwareProfiles.Access access,String sourcePage) {}

    public static final class Report {
        private final String device;
        private final List<Row> rows;

        private Report(String device,List<Row> rows) {
            if(device==null || rows==null)
                throw new IllegalArgumentException("Missing TPURAM geometry view");
            this.device=device;
            this.rows=List.copyOf(rows);
            if(!"MC68332".equals(device) && !this.rows.isEmpty())
                throw new IllegalArgumentException(
                    "Generic/foreign CPU cannot publish MC68332 TPURAM geometry");
            if("MC68332".equals(device) && this.rows.size()!=EXPECTED_ROWS)
                throw new IllegalArgumentException("Incomplete TPURAM geometry view");
        }
        public String device(){ return device; }
        public List<Row> rows(){ return rows; }
        public Row row(String name) {
            if(name==null)return null;
            for(Row row:rows)if(row.name().equals(name))return row;
            return null;
        }
        @Override public boolean equals(Object other) {
            if(this==other)return true;
            if(!(other instanceof Report report))return false;
            return device.equals(report.device) && rows.equals(report.rows);
        }
        @Override public int hashCode() {
            return java.util.Objects.hash(device,rows);
        }
        @Override public String toString() {
            return "Report[device="+device+", rows="+rows+"]";
        }
    }

    private record Spec(String name,int offset) {}

    private static List<Spec> specs() {
        return List.of(
            new Spec("TRAMMCR",0x0b00),
            new Spec("TRAMTST",0x0b02),
            new Spec("TRAMBAR",0x0b04));
    }

    public static boolean isTpuRamRegisterName(String name) {
        return "TRAMMCR".equals(name) || "TRAMTST".equals(name) ||
            "TRAMBAR".equals(name);
    }

    public static Report inspect(HardwareProfiles.Profile profile) {
        if(profile==null)throw new IllegalArgumentException("Missing profile");
        if(!profile.concreteDevice || !"MC68332".equals(profile.id))
            return new Report(profile.id,List.of());

        List<Row> rows=new ArrayList<>();
        for(Spec spec:specs()) {
            HardwareProfiles.Register reg=profile.register(spec.name());
            if(reg==null || !"TPURAM".equals(reg.module) ||
                    reg.offset!=spec.offset() || reg.widthBits!=16 ||
                    reg.access!=HardwareProfiles.Access.SUPERVISOR ||
                    !reg.fields.isEmpty() || reg.resetValue!=null ||
                    reg.writePolicy!=HardwareProfiles.WritePolicy.UNKNOWN)
                throw new IllegalArgumentException(
                    "Unsafe/incomplete TPURAM profile geometry: "+spec.name());
            var claim=ManualPdfPageClaim.physicalRange(reg.sourcePage);
            if(claim==null || claim.first()!=230 || claim.last()!=230 ||
                    !SOURCE_PAGE.equals(reg.sourcePage))
                throw new IllegalArgumentException(
                    "Noncanonical TPURAM source geometry: "+spec.name());
            rows.add(new Row(spec.name(),spec.offset(),16,reg.access,reg.sourcePage));
        }
        return new Report(profile.id,rows);
    }
}
