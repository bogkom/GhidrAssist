package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Canonical read-only MC68332 TPU geometry view.
 *
 * This validates only the profile geometry already pinned by the independent
 * publisher-table witness. It does not authenticate a local PDF and does not
 * assign TPU bitfields, reset values, write semantics, channel functions,
 * parameter contents, execution or live hardware state.
 */
public final class HardwareTpuGeometryEvidence {
    private HardwareTpuGeometryEvidence() {}

    public static final int EXPECTED_ROWS=120;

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
                throw new IllegalArgumentException("Invalid TPU geometry row");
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
                throw new IllegalArgumentException("Missing TPU geometry view");
            for(Row row:rows)
                if(row==null)
                    throw new IllegalArgumentException("Null TPU geometry row");
            this.device=device;
            this.rows=List.copyOf(rows);
            if(!"MC68332".equals(device) && !this.rows.isEmpty())
                throw new IllegalArgumentException(
                    "Generic/foreign CPU cannot publish MC68332 TPU geometry");
            if("MC68332".equals(device) && this.rows.size()!=EXPECTED_ROWS)
                throw new IllegalArgumentException(
                    "Incomplete TPU geometry view");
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

    public static boolean isTpuRegisterName(String name) {
        return name!=null && NAME_SET.contains(name);
    }

    public static Report inspect(HardwareProfiles.Profile profile) {
        if(profile==null)throw new IllegalArgumentException("Missing profile");
        if(!profile.concreteDevice || !"MC68332".equals(profile.id))
            return new Report(profile.id,List.of());

        List<String> expected=names();
        Map<String,Row> rows=new LinkedHashMap<>();
        for(int index=0;index<expected.size();index++) {
            String name=expected.get(index);
            HardwareProfiles.Register reg=profile.register(name);
            if(reg==null || !"TPU".equals(reg.module) || reg.widthBits!=16 ||
                    !reg.fields.isEmpty() || reg.resetValue!=null ||
                    reg.writePolicy!=HardwareProfiles.WritePolicy.UNKNOWN)
                throw new IllegalArgumentException(
                    "Unsafe/incomplete TPU profile geometry: "+name);
            int expectedOffset;
            int page;
            HardwareProfiles.Access access;
            if(index<20) {
                expectedOffset=0xe00+2*index;
                page=244;
                access=index>=10 && index<=13 ?
                    HardwareProfiles.Access.CONFIGURABLE_SUPERVISOR_USER :
                    HardwareProfiles.Access.SUPERVISOR;
            } else {
                int ordinal=index-20;
                int ch=0;
                while(ch<16) {
                    int count=ch<14?6:8;
                    if(ordinal<count)break;
                    ordinal-=count;
                    ch++;
                }
                if(ch>=16)throw new IllegalArgumentException(
                    "Invalid TPU parameter ordinal");
                expectedOffset=0xf00+16*ch+2*ordinal;
                page=251;
                access=HardwareProfiles.Access.UNKNOWN;
            }
            var claim=ManualPdfPageClaim.physicalRange(reg.sourcePage);
            if(reg.offset!=expectedOffset || reg.access!=access ||
                    claim==null || claim.first()!=page || claim.last()!=page)
                throw new IllegalArgumentException(
                    "Noncanonical TPU source geometry: "+name);
            Row row=new Row(name,reg.offset,16,reg.access,reg.sourcePage);
            if(rows.put(name,row)!=null)
                throw new IllegalArgumentException("Duplicate TPU geometry row");
        }
        return new Report(profile.id,new ArrayList<>(rows.values()));
    }
}
