package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.List;

/**
 * Canonical read-only MC68332 TPURAM control geometry.
 *
 * The three D-3 rows are profile geometry only. This class does not
 * authenticate local PDF bytes, decode fields, infer test mode, RAM mapping,
 * instruction execution or live TPURAM state.
 */
public final class HardwareTpuRamGeometryEvidence {
    private HardwareTpuRamGeometryEvidence() {}

    public static final int EXPECTED_ROWS=3;
    private static final String SOURCE_PAGE="D-16 (PDF page 230)";
    private static final List<String> NAMES=List.of("TRAMMCR","TRAMTST","TRAMBAR");

    public record Row(String name,int offset,int widthBits,
            HardwareProfiles.Access access,String sourcePage) {}

    public record Report(String device,List<Row> rows) {
        public Report {
            if(device==null || rows==null)
                throw new IllegalArgumentException("Missing TPURAM geometry view");
            rows=List.copyOf(rows);
            if(!"MC68332".equals(device) && !rows.isEmpty())
                throw new IllegalArgumentException(
                    "Generic/foreign CPU cannot publish MC68332 TPURAM geometry");
            if("MC68332".equals(device) && rows.size()!=EXPECTED_ROWS)
                throw new IllegalArgumentException("Incomplete TPURAM geometry view");
        }
        public Row row(String name) {
            if(name==null)return null;
            for(Row row:rows)if(row.name().equals(name))return row;
            return null;
        }
    }

    public static Report inspect(HardwareProfiles.Profile profile) {
        if(profile==null)throw new IllegalArgumentException("Missing profile");
        if(!profile.concreteDevice || !"MC68332".equals(profile.id))
            return new Report(profile.id,List.of());
        var out=new ArrayList<Row>();
        for(int i=0;i<NAMES.size();i++) {
            String name=NAMES.get(i);
            HardwareProfiles.Register reg=profile.register(name);
            int expectedOffset=0xb00+2*i;
            if(reg==null || !"TPURAM".equals(reg.module) ||
                    reg.offset!=expectedOffset || reg.widthBits!=16 ||
                    reg.access!=HardwareProfiles.Access.SUPERVISOR ||
                    !reg.fields.isEmpty() || reg.resetValue!=null ||
                    reg.writePolicy!=HardwareProfiles.WritePolicy.UNKNOWN)
                throw new IllegalArgumentException(
                    "Unsafe/incomplete TPURAM profile geometry: "+name);
            var claim=ManualPdfPageClaim.physicalRange(reg.sourcePage);
            if(claim==null || claim.first()!=230 || claim.last()!=230 ||
                    !SOURCE_PAGE.equals(reg.sourcePage))
                throw new IllegalArgumentException(
                    "Noncanonical TPURAM source geometry: "+name);
            out.add(new Row(name,expectedOffset,16,reg.access,reg.sourcePage));
        }
        return new Report(profile.id,out);
    }
}
