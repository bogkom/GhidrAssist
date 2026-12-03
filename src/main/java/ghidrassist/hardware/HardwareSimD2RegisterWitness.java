package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;

/**
 * GA-06/10/16: source-only comparison of 49 access-labelled MC68332 SIM D-2
 * register rows, after independent visual inspection of the table image.
 * This does NOT authenticate supplied PDF text, imply a running MM mode,
 * or decode a physical external chip-select map.
 */
public final class HardwareSimD2RegisterWitness {
    private HardwareSimD2RegisterWitness(){}
    public static final int MAX_PAGE_CHARS=256*1024;
    public static final String PUBLISHER_PIN=
        HardwareBitfieldSourceLedger.MC68332_PUBLIC_PDF_SHA256;
    public record Reference(String name,int offset,int widthBits,
            HardwareProfiles.Access access,int physicalPage,String printedPage) {
        public Reference {
            if(name==null || !name.matches("[A-Z0-9]{3,20}") ||
                    offset<0 || offset>=0x1000 ||
                    (widthBits!=8 && widthBits!=16) ||
                    access==null || physicalPage<1 || printedPage==null)
                throw new IllegalArgumentException("Bad reviewed SIM row");
        }
        public String tableAddress(){
            // Table D-2 prints aligned 16-bit ROW addresses, even when
            // only the lower byte at offset+1 implements an 8-bit register.
            // The profile must retain the real odd byte address.
            return String.format(Locale.ROOT,"$YFF%03X",
                widthBits==8?offset&~1:offset);
        }
    }
    private static final List<Reference> FIXED=List.of(
        new Reference("SIMCR",0x0a00,16,
            HardwareProfiles.Access.SUPERVISOR,218,"D-4"),
        new Reference("SIMTR",0x0a02,16,
            HardwareProfiles.Access.SUPERVISOR,218,"D-4"),
        new Reference("SYNCR",0x0a04,16,
            HardwareProfiles.Access.SUPERVISOR,218,"D-4"),
        new Reference("RSR",0x0a07,8,
            HardwareProfiles.Access.SUPERVISOR,218,"D-4"),
        new Reference("SIMTRE",0x0a08,16,
            HardwareProfiles.Access.SUPERVISOR,218,"D-4"),
        new Reference("PORTE0",0x0a11,8,
            HardwareProfiles.Access.CONFIGURABLE_SUPERVISOR_USER,218,"D-4"),
        new Reference("PORTE1",0x0a13,8,
            HardwareProfiles.Access.CONFIGURABLE_SUPERVISOR_USER,218,"D-4"),
        new Reference("DDRE",0x0a15,8,
            HardwareProfiles.Access.CONFIGURABLE_SUPERVISOR_USER,218,"D-4"),
        new Reference("PEPAR",0x0a17,8,
            HardwareProfiles.Access.SUPERVISOR,218,"D-4"),
        new Reference("PORTF0",0x0a19,8,
            HardwareProfiles.Access.CONFIGURABLE_SUPERVISOR_USER,218,"D-4"),
        new Reference("PORTF1",0x0a1b,8,
            HardwareProfiles.Access.CONFIGURABLE_SUPERVISOR_USER,218,"D-4"),
        new Reference("DDRF",0x0a1d,8,
            HardwareProfiles.Access.CONFIGURABLE_SUPERVISOR_USER,218,"D-4"),
        new Reference("PFPAR",0x0a1f,8,
            HardwareProfiles.Access.SUPERVISOR,218,"D-4"),
        new Reference("SYPCR",0x0a21,8,
            HardwareProfiles.Access.SUPERVISOR,218,"D-4"),
        new Reference("PICR",0x0a22,16,
            HardwareProfiles.Access.SUPERVISOR,218,"D-4"),
        new Reference("PITR",0x0a24,16,
            HardwareProfiles.Access.SUPERVISOR,218,"D-4"),
        new Reference("SWSR",0x0a27,8,
            HardwareProfiles.Access.SUPERVISOR,218,"D-4"),
        new Reference("TSTMSRA",0x0a30,16,
            HardwareProfiles.Access.SUPERVISOR,218,"D-4"),
        new Reference("TSTMSRB",0x0a32,16,
            HardwareProfiles.Access.SUPERVISOR,218,"D-4"),
        new Reference("TSTSC",0x0a34,16,
            HardwareProfiles.Access.SUPERVISOR,218,"D-4"),
        new Reference("TSTRC",0x0a36,16,
            HardwareProfiles.Access.SUPERVISOR,218,"D-4"),
        new Reference("CREG",0x0a38,16,
            HardwareProfiles.Access.SUPERVISOR,218,"D-4"),
        new Reference("DREG",0x0a3a,16,
            HardwareProfiles.Access.CONFIGURABLE_SUPERVISOR_USER,218,"D-4"),
        new Reference("PORTC",0x0a41,8,
            HardwareProfiles.Access.CONFIGURABLE_SUPERVISOR_USER,218,"D-4"),
        new Reference("CSPAR0",0x0a44,16,
            HardwareProfiles.Access.SUPERVISOR,218,"D-4"),
        new Reference("CSPAR1",0x0a46,16,
            HardwareProfiles.Access.SUPERVISOR,218,"D-4"),
        new Reference("CSBARBT",0x0a48,16,
            HardwareProfiles.Access.SUPERVISOR,218,"D-4"),
        new Reference("CSORBT",0x0a4a,16,
            HardwareProfiles.Access.SUPERVISOR,218,"D-4"));
    // CSBAR4 has no access-class cell in publisher Table D-2, D-4.
    // Its address is separately covered by HardwareSimChipSelectTableWitness;
    // do not infer S from neighbouring rows in this access-class audit.
    public static final List<Reference> REVIEWED=reviewedInventory();
    private static List<Reference> reviewedInventory() {
        var rows=new ArrayList<>(FIXED);
        for(int cs=0;cs<=10;cs++) {
            int offset=0xa4c+4*cs;
            if(cs!=4)rows.add(new Reference("CSBAR"+cs,offset,16,
                HardwareProfiles.Access.SUPERVISOR,cs<4?218:219,cs<4?"D-4":"D-5"));
            rows.add(new Reference("CSOR"+cs,offset+2,16,
                HardwareProfiles.Access.SUPERVISOR,cs<4?218:219,cs<4?"D-4":"D-5"));
        }
        return List.copyOf(rows);
    }
    public enum State {
        MATCHED_TABLE_AND_PROFILE, TABLE_ROW_MISSING,
        PROFILE_DEFINITION_DIFFERENT, PROFILE_REGISTER_MISSING,
        TABLE_PAGE_MISSING
    }
    public record Row(Reference reviewed,State state,String profileSourcePage) {}
    public record Result(String device,int matched,int incomplete,
            List<Row> rows) {
        public Result {rows=List.copyOf(rows);}
        public boolean completeSample(){
            return "MC68332".equals(device) && matched==REVIEWED.size() &&
                incomplete==0 && rows.size()==REVIEWED.size();
        }
        public String markdown(){
            var s=new StringBuilder(
                "## MC68332 SIM Table D-2 bounded register source witnesses\n\n")
                .append("- Explicit device: ").append(device)
                .append("; source PDF pin: ").append(PUBLISHER_PIN)
                .append(" (validated ONLY by separate publisher CI, not local text).\n")
                .append("- Matched table-and-profile source claims: ")
                .append(matched).append("; incomplete/changed: ")
                .append(incomplete).append(".\n")
                .append("- **SOURCE ROW ONLY**: register offset, access class ")
                .append("and width are still *static* device-profile facts. ")
                .append("Not MCU execution, configured MM, CSBAR/CSOR physical ")
                .append("mapping, read/write policy or Review/Apply permission.\n\n")
                .append("| Name | Table address claim | Register offset | ")
                .append("Width | Access class | Printed/PDF table page | ")
                .append("Profile source page | State |\n")
                .append("|---|---|---|---:|---|---|---|---|\n");
            for(var r:rows){
                var v=r.reviewed();
                s.append("| ").append(v.name()).append(" | ")
                 .append(v.tableAddress()).append(" | 0x")
                 .append(String.format(Locale.ROOT,"%04X",v.offset()))
                 .append(" | ").append(v.widthBits())
                 .append(" | ").append(v.access())
                 .append(" | ").append(v.printedPage()).append("/PDF ")
                 .append(v.physicalPage())
                 .append(" | ").append(r.profileSourcePage())
                 .append(" | ").append(r.state()).append(" |\n");
            }
            return s.toString();
        }
    }
    private static boolean rowInPage(Reference reference,String text) {
        // The PDF text layer may wrap one long table cell onto a second
        // line (e.g. SYPCR). Never search an adjacent register row for the
        // missing name; a bounded negative lookahead stops at next address.
        String normalized=text.replace('\u00a0',' ').toUpperCase(Locale.ROOT);
        String address=Pattern.quote(reference.tableAddress());
        String token=Pattern.quote(reference.name());
        String access=reference.access()==HardwareProfiles.Access.SUPERVISOR?
            "S":"S/U";
        String unused=reference.widthBits()==8?
            "(?=[^\\r\\n]*NOT USED)":"(?![^\\r\\n]*NOT USED)";
        return Pattern.compile("(?<![A-Z/])"+Pattern.quote(access)+"\\s+"+address+
            unused+
            "(?:(?!\\$YFFA[0-9A-F]{2})[\\s\\S]){0,256}?"+
            "(?<![A-Z0-9_])"+token+"(?![A-Z0-9_])")
            .matcher(normalized).find();
    }
    private static boolean containsPhysicalPage(String label,int page) {
        var range=ManualPdfPageClaim.physicalRange(label);
        return range!=null && range.first()<=page && range.last()>=page;
    }
    public static Result inspect(HardwareProfiles.Profile profile,
                                  Map<Integer,String> extractedPages){
        if(profile==null || extractedPages==null ||
                extractedPages.size()>2)
            throw new IllegalArgumentException("Explicit device and two-page budget required");
        var pages=new TreeMap<Integer,String>();
        for(var e:extractedPages.entrySet()){
            if(e.getKey()==null || (e.getKey()!=218 && e.getKey()!=219) ||
                    e.getValue()==null || e.getValue().length()>MAX_PAGE_CHARS)
                throw new IllegalArgumentException("Unexpected physical PDF page");
            pages.put(e.getKey(),e.getValue());
        }
        if(!profile.concreteDevice || !"MC68332".equals(profile.id))
            return new Result(profile.id,0,0,List.of());
        int valid=0,invalid=0;
        var rows=new ArrayList<Row>();
        for(var r:REVIEWED){
            var live=profile.register(r.name());
            String page=live==null?"UNKNOWN":live.sourcePage;
            State state;
            if(live==null)state=State.PROFILE_REGISTER_MISSING;
            else if(live.offset!=r.offset() ||
                    live.widthBits!=r.widthBits() ||
                    live.access!=r.access() ||
                    !containsPhysicalPage(live.sourcePage,r.physicalPage()))
                state=State.PROFILE_DEFINITION_DIFFERENT;
            else if(!pages.containsKey(r.physicalPage()) ||
                    pages.get(r.physicalPage()).isBlank())
                state=State.TABLE_PAGE_MISSING;
            else if(!rowInPage(r,pages.get(r.physicalPage())))
                state=State.TABLE_ROW_MISSING;
            else state=State.MATCHED_TABLE_AND_PROFILE;
            if(state==State.MATCHED_TABLE_AND_PROFILE)valid++;
            else invalid++;
            rows.add(new Row(r,state,page));
        }
        return new Result(profile.id,valid,invalid,rows);
    }
}
