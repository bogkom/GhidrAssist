package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Canonical read-only MC68332 SIM auxiliary-register geometry view.
 *
 * The rows are already independently pinned by HardwareSimD2RegisterWitness
 * to publisher Table D-2. This view exposes address/width/access/source-page
 * provenance only. It does not assign bitfields, reset values, test-mode
 * semantics, execution, runtime values or live hardware state.
 */
public final class HardwareSimAuxGeometryEvidence {
    private HardwareSimAuxGeometryEvidence() {}

    public static final int EXPECTED_ROWS=9;
    private static final String SOURCE_PAGE="D-4 (PDF page 218)";

    private record Spec(String name,int offset,int width,
            HardwareProfiles.Access access) {}

    private static final List<Spec> SPECS=List.of(
        new Spec("SIMTR",0x0a02,16,HardwareProfiles.Access.SUPERVISOR),
        new Spec("SIMTRE",0x0a08,16,HardwareProfiles.Access.SUPERVISOR),
        new Spec("TSTMSRA",0x0a30,16,HardwareProfiles.Access.SUPERVISOR),
        new Spec("TSTMSRB",0x0a32,16,HardwareProfiles.Access.SUPERVISOR),
        new Spec("TSTSC",0x0a34,16,HardwareProfiles.Access.SUPERVISOR),
        new Spec("TSTRC",0x0a36,16,HardwareProfiles.Access.SUPERVISOR),
        new Spec("CREG",0x0a38,16,HardwareProfiles.Access.SUPERVISOR),
        new Spec("DREG",0x0a3a,16,
            HardwareProfiles.Access.CONFIGURABLE_SUPERVISOR_USER),
        new Spec("PORTC",0x0a41,8,
            HardwareProfiles.Access.CONFIGURABLE_SUPERVISOR_USER));
    private static final Set<String> NAMES=SPECS.stream()
        .map(Spec::name).collect(java.util.stream.Collectors.toUnmodifiableSet());

    public static final class Row {
        private final String name;
        private final int offset;
        private final int widthBits;
        private final HardwareProfiles.Access access;
        private final String sourcePage;

        private Row(String name,int offset,int widthBits,
                HardwareProfiles.Access access,String sourcePage) {
            if(name==null || name.isBlank() || offset<0 ||
                    (widthBits!=8 && widthBits!=16 && widthBits!=32) ||
                    access==null || sourcePage==null || sourcePage.isBlank())
                throw new IllegalArgumentException("Invalid SIM auxiliary geometry row");
            this.name=name;
            this.offset=offset;
            this.widthBits=widthBits;
            this.access=access;
            this.sourcePage=sourcePage;
        }

        public String name(){ return name; }
        public int offset(){ return offset; }
        public int widthBits(){ return widthBits; }
        public HardwareProfiles.Access access(){ return access; }
        public String sourcePage(){ return sourcePage; }

        @Override public boolean equals(Object other) {
            if(this==other)return true;
            if(!(other instanceof Row row))return false;
            return offset==row.offset && widthBits==row.widthBits &&
                name.equals(row.name) && access==row.access &&
                sourcePage.equals(row.sourcePage);
        }
        @Override public int hashCode() {
            return java.util.Objects.hash(name,offset,widthBits,access,sourcePage);
        }
        @Override public String toString() {
            return "Row[name="+name+", offset="+offset+
                ", widthBits="+widthBits+", access="+access+
                ", sourcePage="+sourcePage+"]";
        }
    }

    public static final class Report {
        private final String device;
        private final List<Row> rows;

        private Report(String device,List<Row> rows) {
            if(device==null || rows==null)
                throw new IllegalArgumentException("Missing SIM auxiliary geometry view");
            for(Row row:rows)
                if(row==null)
                    throw new IllegalArgumentException("Null SIM auxiliary geometry row");
            this.device=device;
            this.rows=List.copyOf(rows);
            if(!"MC68332".equals(device) && !this.rows.isEmpty())
                throw new IllegalArgumentException(
                    "Generic/foreign CPU cannot publish MC68332 SIM auxiliary geometry");
            if("MC68332".equals(device) && this.rows.size()!=EXPECTED_ROWS)
                throw new IllegalArgumentException(
                    "Incomplete SIM auxiliary geometry view");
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

    public static boolean isSimAuxRegisterName(String name) {
        return name!=null && NAMES.contains(name);
    }

    public static Report inspect(HardwareProfiles.Profile profile) {
        if(profile==null)throw new IllegalArgumentException("Missing profile");
        if(!profile.concreteDevice || !"MC68332".equals(profile.id))
            return new Report(profile.id,List.of());

        Map<String,Row> rows=new LinkedHashMap<>();
        for(Spec spec:SPECS) {
            HardwareProfiles.Register reg=profile.register(spec.name());
            if(reg==null || !"SIM".equals(reg.module) ||
                    reg.offset!=spec.offset() || reg.widthBits!=spec.width() ||
                    reg.access!=spec.access() || !reg.fields.isEmpty() ||
                    reg.resetValue!=null ||
                    reg.writePolicy!=HardwareProfiles.WritePolicy.UNKNOWN)
                throw new IllegalArgumentException(
                    "Unsafe/incomplete SIM auxiliary profile geometry: "+spec.name());
            var claim=ManualPdfPageClaim.physicalRange(reg.sourcePage);
            if(claim==null || claim.first()!=218 || claim.last()!=218 ||
                    !SOURCE_PAGE.equals(reg.sourcePage))
                throw new IllegalArgumentException(
                    "Noncanonical SIM auxiliary source geometry: "+spec.name());
            Row row=new Row(spec.name(),spec.offset(),spec.width(),
                spec.access(),reg.sourcePage);
            if(rows.put(spec.name(),row)!=null)
                throw new IllegalArgumentException(
                    "Duplicate SIM auxiliary geometry row");
        }
        return new Report(profile.id,new ArrayList<>(rows.values()));
    }
}
