package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Canonical read-only MC68332 QSM geometry view.
 *
 * This validates only the profile geometry already pinned by the independent
 * publisher Table D-4 witness. It does not authenticate local PDF bytes and
 * does not assign SCI/QSPI bitfields, queue contents, execution or live state.
 */
public final class HardwareQsmGeometryEvidence {
    private HardwareQsmGeometryEvidence() {}

    public static final int EXPECTED_ROWS=64;
    private static final String SOURCE_PAGE="D-18 (PDF page 232)";

    public record Row(String name,int offset,int widthBits,
            HardwareProfiles.Access access,String sourcePage) {}

    public static final class Report {
        private final String device;
        private final List<Row> rows;

        private Report(String device,List<Row> rows) {
            if(device==null || rows==null)
                throw new IllegalArgumentException("Missing QSM geometry view");
            this.device=device;
            this.rows=List.copyOf(rows);
            if(!"MC68332".equals(device) && !this.rows.isEmpty())
                throw new IllegalArgumentException(
                    "Generic/foreign CPU cannot publish MC68332 QSM geometry");
            if("MC68332".equals(device) && this.rows.size()!=EXPECTED_ROWS)
                throw new IllegalArgumentException("Incomplete QSM geometry view");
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

    private record Spec(String name,int offset,int width,
            HardwareProfiles.Access access) {}

    private static List<Spec> buildSpecs() {
        var out=new ArrayList<Spec>();
        var s=HardwareProfiles.Access.SUPERVISOR;
        var su=HardwareProfiles.Access.CONFIGURABLE_SUPERVISOR_USER;
        out.add(new Spec("QSMCR",0xc00,16,s));
        out.add(new Spec("QTEST",0xc02,16,s));
        out.add(new Spec("QILR",0xc04,8,s));
        out.add(new Spec("QIVR",0xc05,8,s));
        out.add(new Spec("SCCR0",0xc08,16,su));
        out.add(new Spec("SCCR1",0xc0a,16,su));
        out.add(new Spec("SCSR",0xc0c,16,su));
        out.add(new Spec("SCDR",0xc0e,16,su));
        out.add(new Spec("PORTQS",0xc15,8,su));
        out.add(new Spec("PQSPAR",0xc16,8,su));
        out.add(new Spec("DDRQS",0xc17,8,su));
        out.add(new Spec("SPCR0",0xc18,16,su));
        out.add(new Spec("SPCR1",0xc1a,16,su));
        out.add(new Spec("SPCR2",0xc1c,16,su));
        out.add(new Spec("SPCR3",0xc1e,8,su));
        out.add(new Spec("SPSR",0xc1f,8,su));
        for(int i=0;i<16;i++)out.add(new Spec("RR"+i,0xd00+2*i,16,su));
        for(int i=0;i<16;i++)out.add(new Spec("TR"+i,0xd20+2*i,16,su));
        for(int i=0;i<16;i++)out.add(new Spec("CR"+i,0xd40+i,8,su));
        return List.copyOf(out);
    }

    private static final List<Spec> SPECS=buildSpecs();
    private static final Set<String> NAME_SET=SPECS.stream()
        .map(Spec::name).collect(java.util.stream.Collectors.toUnmodifiableSet());

    private static List<Spec> specs() {
        return SPECS;
    }

    public static boolean isQsmRegisterName(String name) {
        return name!=null && NAME_SET.contains(name);
    }

    public static Report inspect(HardwareProfiles.Profile profile) {
        if(profile==null)throw new IllegalArgumentException("Missing profile");
        if(!profile.concreteDevice || !"MC68332".equals(profile.id))
            return new Report(profile.id,List.of());

        Map<String,Row> rows=new LinkedHashMap<>();
        for(Spec spec:specs()) {
            HardwareProfiles.Register reg=profile.register(spec.name());
            if(reg==null || !"QSM".equals(reg.module) ||
                    reg.offset!=spec.offset() || reg.widthBits!=spec.width() ||
                    reg.access!=spec.access() || !reg.fields.isEmpty() ||
                    reg.resetValue!=null ||
                    reg.writePolicy!=HardwareProfiles.WritePolicy.UNKNOWN) {
                throw new IllegalArgumentException(
                    "Unsafe/incomplete QSM profile geometry: "+spec.name());
            }
            var claim=ManualPdfPageClaim.physicalRange(reg.sourcePage);
            if(claim==null || claim.first()!=232 || claim.last()!=232 ||
                    !SOURCE_PAGE.equals(reg.sourcePage))
                throw new IllegalArgumentException(
                    "Noncanonical QSM source geometry: "+spec.name());
            Row row=new Row(spec.name(),spec.offset(),spec.width(),
                spec.access(),reg.sourcePage);
            if(rows.put(spec.name(),row)!=null)
                throw new IllegalArgumentException("Duplicate QSM geometry row");
        }
        return new Report(profile.id,new ArrayList<>(rows.values()));
    }
}
