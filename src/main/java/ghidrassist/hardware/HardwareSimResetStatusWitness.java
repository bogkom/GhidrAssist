package ghidrassist.hardware;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

public final class HardwareSimResetStatusWitness {
    private HardwareSimResetStatusWitness(){}
    public static final int PHYSICAL_PAGE=221;
    public static final int MAX_PAGE_CHARS=256*1024;
    public static final int MAX_TOKEN_DISTANCE=180;
    public static final String EXPECTED_PUBLISHER_SHA256=
        HardwareBitfieldSourceLedger.MC68332_PUBLIC_PDF_SHA256;
    public static final String EXPECTED_EDITION=
        HardwareBitfieldSourceLedger.MC68332_EDITION_CLAIM;

    public record Reviewed(String field,long mask,String meaningToken) {
        public Reviewed {
            if(field==null || !field.matches("[A-Z][A-Z0-9_]{0,15}") ||
                    mask==0 || meaningToken==null || meaningToken.isBlank())
                throw new IllegalArgumentException("Invalid reviewed RSR field");
        }
    }
    private static final List<Reviewed> REVIEWED=List.of(
        new Reviewed("EXT",0x80,"EXTERNAL SIGNAL"),
        new Reviewed("POW",0x40,"POWER-UP RESET CIRCUIT"),
        new Reviewed("SW",0x20,"SOFTWARE WATCHDOG CIRCUIT"),
        new Reviewed("HLT",0x10,"HALT MONITOR"),
        new Reviewed("LOC",0x04,"CLOCK FREQUENCY REFERENCE"),
        new Reviewed("SYS",0x02,"RESET INSTRUCTION"),
        new Reviewed("TST",0x01,"SYSTEM TEST ONLY")
    );
    public static List<Reviewed> reviewed(){return REVIEWED;}

    public record Claim(String field,long mask,int offset,int widthBits,
            String pageLabel,HardwareProfiles.WritePolicy writePolicy) {
        public Claim {
            if(field==null || mask==0 || offset<0 || widthBits<1 ||
                    pageLabel==null || writePolicy==null)
                throw new IllegalArgumentException("Invalid RSR profile claim");
        }
    }
    public enum State {
        MATCHED_TEXT_CANDIDATE, PROFILE_FIELD_MISSING,
        MASK_WIDTH_OFFSET_OR_POLICY_DIFFERENT, DESCRIPTION_PAGE_WRONG,
        PAGE_TEXT_MISSING, PAGE_IDENTITY_MISMATCH, REGISTER_SECTION_MISSING,
        DIAGRAM_LABELS_MISSING, FIELD_HEADING_MISSING,
        MEANING_TOKEN_NOT_NEAR_HEADING
    }
    public record Row(Reviewed reviewed,State state,String excerpt,
            String excerptSha256) {
        public Row {
            if(reviewed==null || state==null)
                throw new IllegalArgumentException("Invalid RSR citation row");
            if(state==State.MATCHED_TEXT_CANDIDATE) {
                if(excerpt==null || excerpt.isBlank() ||
                        excerpt.length()>MAX_PAGE_CHARS ||
                        excerptSha256==null ||
                        !excerptSha256.matches("[0-9a-f]{64}") ||
                        !sha256(excerpt).equals(excerptSha256))
                    throw new IllegalArgumentException("Invalid positive RSR excerpt");
            } else if(excerpt!=null || excerptSha256!=null)
                throw new IllegalArgumentException("Unverified RSR row retained text");
        }
    }
    public record Report(String device,String expectedEdition,
            String expectedPublisherSha256,List<Row> rows,int matched,
            int unexpectedClaims) {
        public Report {
            if(device==null || expectedEdition==null ||
                    expectedPublisherSha256==null || rows==null ||
                    rows.size()>REVIEWED.size() || matched<0 ||
                    unexpectedClaims<0 || unexpectedClaims>64 ||
                    rows.stream().anyMatch(Objects::isNull))
                throw new IllegalArgumentException("Invalid RSR source report");
            if("MC68332".equals(device)) {
                if(!EXPECTED_EDITION.equals(expectedEdition) ||
                        !EXPECTED_PUBLISHER_SHA256.equals(expectedPublisherSha256) ||
                        rows.size()!=REVIEWED.size())
                    throw new IllegalArgumentException("Incomplete reviewed RSR source");
                int positives=0;
                for(int i=0;i<REVIEWED.size();i++) {
                    if(!REVIEWED.get(i).equals(rows.get(i).reviewed()))
                        throw new IllegalArgumentException("Reordered/foreign RSR source");
                    if(rows.get(i).state()==State.MATCHED_TEXT_CANDIDATE)positives++;
                }
                if(positives!=matched)
                    throw new IllegalArgumentException("RSR matched count contradiction");
            } else if(!"UNKNOWN".equals(expectedEdition) ||
                    !"UNKNOWN".equals(expectedPublisherSha256) ||
                    !rows.isEmpty() || matched!=0 || unexpectedClaims!=0)
                throw new IllegalArgumentException("Generic CPU32 cannot inherit RSR source");
            rows=List.copyOf(rows);
        }
        public boolean allSevenCandidatesMatch(){
            return "MC68332".equals(device) && matched==7 &&
                rows.size()==7 && unexpectedClaims==0;
        }
        public String markdown(){
            StringBuilder b=new StringBuilder(
                "## GA-10/16 MC68332 RSR field citations\n\n")
                .append("- Device: ").append(device)
                .append("; edition claim: ").append(expectedEdition)
                .append("; expected publisher SHA-256 (CI ONLY): ")
                .append(expectedPublisherSha256).append(".\n")
                .append("- Reviewed status fields: ").append(rows.size())
                .append("; matched text candidates: ").append(matched)
                .append("; unexpected claims: ").append(unexpectedClaims)
                .append(".\n- Static reset-cause status only. Indexed/source text ")
                .append("does not establish which reset occurred; RSR writes have no ")
                .append("effect and no runtime MCU state is inferred.\n\n")
                .append("| Field | Mask | Physical/printed folio | State | Excerpt SHA-256 |\n")
                .append("|---|---|---|---|---|\n");
            for(Row row:rows)
                b.append("| ").append(row.reviewed().field())
                    .append(" | 0x")
                    .append(Long.toHexString(row.reviewed().mask())
                        .toUpperCase(Locale.ROOT))
                    .append(" | PDF 221 / D-7 | ").append(row.state())
                    .append(" | ")
                    .append(row.excerptSha256()==null?"UNKNOWN":row.excerptSha256())
                    .append(" |\n");
            return b.toString();
        }
    }

    private static String normalize(String source){
        return source.replace('\u2014','-').replace('\u2013','-')
            .replace('\u2019',(char)39).replace('\u00a0',' ')
            .replace("\u00ad","").replace("\u0002","")
            .replaceAll("\\s+"," ").strip().toUpperCase(Locale.ROOT);
    }
    private static String sha256(String value){
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch(NoSuchAlgorithmException impossible){
            throw new IllegalStateException(impossible);
        }
    }
    private static String section(String page){
        int start=page.indexOf("D.2.4 RSR");
        if(start<0)return null;
        int end=page.indexOf("D.2.5 SIMTRE",start+8);
        return page.substring(start,end<0?page.length():end);
    }

    public static Report inspect(HardwareProfiles.Profile profile,
            Map<Integer,String> rawPages){
        if(profile==null || rawPages==null || rawPages.size()>1)
            throw new IllegalArgumentException("Explicit bounded RSR source required");
        if(!profile.concreteDevice || !"MC68332".equals(profile.id))
            return new Report(profile.id,"UNKNOWN","UNKNOWN",List.of(),0,0);
        var register=profile.register("RSR");
        List<Claim> claims=new ArrayList<>();
        if(register!=null)
            for(var field:register.fields)
                claims.add(new Claim(field.name,Integer.toUnsignedLong(field.mask),
                    register.offset,register.widthBits,field.sourcePage,
                    register.writePolicy));
        return compareClaims(profile.id,claims,rawPages);
    }

    public static Report compareClaims(String device,List<Claim> claims,
            Map<Integer,String> rawPages){
        if(device==null || claims==null || rawPages==null ||
                claims.size()>64 || rawPages.size()>1)
            throw new IllegalArgumentException("Unbounded RSR source witness");
        Map<String,Claim> source=new HashMap<>();
        for(Claim claim:claims)
            if(claim==null || source.putIfAbsent(claim.field(),claim)!=null)
                throw new IllegalArgumentException("Duplicate/null RSR field claim");
        String raw=rawPages.get(PHYSICAL_PAGE);
        if(raw!=null && raw.length()>MAX_PAGE_CHARS)
            throw new IllegalArgumentException("Oversized RSR page text");
        String page=raw==null?null:normalize(raw);
        if(!"MC68332".equals(device))
            return new Report(device,"UNKNOWN","UNKNOWN",List.of(),0,0);
        List<Row> rows=new ArrayList<>();
        int matched=0;
        for(Reviewed ref:REVIEWED){
            Claim claim=source.remove(ref.field());
            State state;
            String excerpt=null,hash=null;
            if(claim==null)state=State.PROFILE_FIELD_MISSING;
            else if(claim.mask()!=ref.mask() || claim.offset()!=0x0a07 ||
                    claim.widthBits()!=8 ||
                    claim.writePolicy()!=HardwareProfiles.WritePolicy.READ_ONLY)
                state=State.MASK_WIDTH_OFFSET_OR_POLICY_DIFFERENT;
            else if(!"D-7 (PDF page 221)".equals(claim.pageLabel()))
                state=State.DESCRIPTION_PAGE_WRONG;
            else if(page==null || page.isBlank())state=State.PAGE_TEXT_MISSING;
            else if(!page.contains("MC68332") ||
                    !page.contains("USER'S MANUAL") || !page.contains("D-7"))
                state=State.PAGE_IDENTITY_MISMATCH;
            else {
                String s=section(page);
                if(s==null)state=State.REGISTER_SECTION_MISSING;
                else if(!s.contains("NOT USED EXT POW SW HLT 0 LOC SYS TST") ||
                        !s.contains("15 8 7 6 5 4 3 2 1 0"))
                    state=State.DIAGRAM_LABELS_MISSING;
                else {
                    String heading=ref.field()+" -";
                    int at=s.indexOf(heading);
                    if(at<0)state=State.FIELD_HEADING_MISSING;
                    else {
                        int from=at+heading.length();
                        int meaning=s.indexOf(ref.meaningToken(),from);
                        if(meaning<from || meaning-from>MAX_TOKEN_DISTANCE)
                            state=State.MEANING_TOKEN_NOT_NEAR_HEADING;
                        else {
                            excerpt=s.substring(at,
                                meaning+ref.meaningToken().length());
                            hash=sha256(excerpt);
                            state=State.MATCHED_TEXT_CANDIDATE;
                            matched++;
                        }
                    }
                }
            }
            rows.add(new Row(ref,state,excerpt,hash));
        }
        return new Report(device,EXPECTED_EDITION,EXPECTED_PUBLISHER_SHA256,
            rows,matched,source.size());
    }
}
