package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * GA-06/10/16: independent MC68332 D-8/D-9 Port E/F field witness.
 * Caller-supplied extracted text is not authentication; official CI first
 * pins the complete publisher PDF SHA-256 and then supplies pages 222/223.
 */
public final class HardwareSimPortFieldWitness {
    private HardwareSimPortFieldWitness(){}
    public static final int PAGE_E=222;
    public static final int PAGE_F=223;
    public static final int MAX_PAGE_CHARS=256*1024;
    public static final String EXPECTED_PUBLISHER_SHA256=
        HardwareBitfieldSourceLedger.MC68332_PUBLIC_PDF_SHA256;
    public static final String EXPECTED_EDITION=
        HardwareBitfieldSourceLedger.MC68332_EDITION_CLAIM;

    public record RegisterSpec(String register,int offset,String pageLabel,
            List<String> fields,List<Integer> masks,List<String> meanings) {
        public RegisterSpec {
            if(register==null || !register.matches("[A-Z0-9]{3,8}") ||
                    offset<0 || pageLabel==null || fields==null || masks==null ||
                    meanings==null || fields.size()!=8 || masks.size()!=8 ||
                    meanings.size()!=8 ||
                    fields.stream().anyMatch(x->x==null ||
                        !x.matches("[A-Z][A-Z0-9]{1,7}")) ||
                    masks.stream().anyMatch(x->x==null || x<=0 || x>0xff) ||
                    meanings.stream().anyMatch(x->x==null || x.isBlank()))
                throw new IllegalArgumentException("Invalid Port E/F source spec");
            fields=List.copyOf(fields);masks=List.copyOf(masks);
            meanings=List.copyOf(meanings);
        }
    }
    private static List<String> bits(String prefix){
        List<String> out=new ArrayList<>();
        for(int bit=7;bit>=0;bit--)out.add(prefix+bit);
        return List.copyOf(out);
    }
    private static final List<Integer> MASKS=
        List.of(0x80,0x40,0x20,0x10,0x08,0x04,0x02,0x01);
    private static List<String> dataMeanings(String port){
        List<String> out=new ArrayList<>();
        for(int bit=7;bit>=0;bit--)
            out.add("Port "+port+" data-latch bit "+bit);
        return List.copyOf(out);
    }
    private static List<String> directionMeanings(String port){
        List<String> out=new ArrayList<>();
        for(int bit=7;bit>=0;bit--)
            out.add("Port "+port+" direction bit "+bit+": 1=output, 0=input");
        return List.copyOf(out);
    }
    private static List<String> assignmentMeanings(String port,String[] signals){
        List<String> out=new ArrayList<>();
        for(int bit=7;bit>=0;bit--)
            out.add("Port "+port+" assignment bit "+bit+": 1="+
                signals[7-bit]+", 0=P"+port+bit+" I/O");
        return List.copyOf(out);
    }
    private static final String[] E_ASSIGN=
        {"SIZ1","SIZ0","AS","DS","RMC","AVEC","DSACK1","DSACK0"};
    private static final String[] F_ASSIGN=
        {"IRQ7","IRQ6","IRQ5","IRQ4","IRQ3","IRQ2","IRQ1","MODCLK"};
    private static final List<RegisterSpec> REVIEWED=List.of(
        new RegisterSpec("PORTE0",0x0a11,"D-8 (PDF page 222)",
            bits("PE"),MASKS,dataMeanings("E")),
        new RegisterSpec("PORTE1",0x0a13,"D-8 (PDF page 222)",
            bits("PE"),MASKS,dataMeanings("E")),
        new RegisterSpec("DDRE",0x0a15,"D-8 (PDF page 222)",
            bits("DDE"),MASKS,directionMeanings("E")),
        new RegisterSpec("PEPAR",0x0a17,"D-8 (PDF page 222)",
            bits("PEPA"),MASKS,assignmentMeanings("E",E_ASSIGN)),
        new RegisterSpec("PORTF0",0x0a19,"D-9 (PDF page 223)",
            bits("PF"),MASKS,dataMeanings("F")),
        new RegisterSpec("PORTF1",0x0a1b,"D-9 (PDF page 223)",
            bits("PF"),MASKS,dataMeanings("F")),
        new RegisterSpec("DDRF",0x0a1d,"D-9 (PDF page 223)",
            bits("DDF"),MASKS,directionMeanings("F")),
        new RegisterSpec("PFPAR",0x0a1f,"D-9 (PDF page 223)",
            bits("PFPA"),MASKS,assignmentMeanings("F",F_ASSIGN))
    );
    public static List<RegisterSpec> reviewed(){return REVIEWED;}

    public enum State {
        MATCHED_SOURCE_CANDIDATE, REGISTER_MISSING, GEOMETRY_DIFFERENT,
        FIELD_INVENTORY_DIFFERENT, FIELD_PAGE_DIFFERENT,
        PAGE_TEXT_MISSING, PAGE_IDENTITY_MISMATCH,
        REGISTER_SECTION_MISSING, DIAGRAM_LABELS_MISSING,
        MEANING_OR_ASSIGNMENT_MISSING
    }
    public record Row(RegisterSpec reviewed,State state) {
        public Row {
            if(reviewed==null || state==null)
                throw new IllegalArgumentException("Invalid Port E/F witness row");
        }
    }
    public record Report(String device,String expectedEdition,
            String expectedPublisherSha256,List<Row> rows,int matched) {
        public Report {
            if(device==null || expectedEdition==null ||
                    expectedPublisherSha256==null || rows==null || matched<0 ||
                    rows.stream().anyMatch(x->x==null))
                throw new IllegalArgumentException("Invalid Port E/F source report");
            if("MC68332".equals(device)) {
                if(!EXPECTED_EDITION.equals(expectedEdition) ||
                        !EXPECTED_PUBLISHER_SHA256.equals(expectedPublisherSha256) ||
                        rows.size()!=REVIEWED.size())
                    throw new IllegalArgumentException(
                        "Incomplete reviewed Port E/F source");
                int positives=0;
                for(int i=0;i<REVIEWED.size();i++) {
                    if(!REVIEWED.get(i).equals(rows.get(i).reviewed()))
                        throw new IllegalArgumentException(
                            "Reordered/foreign Port E/F source");
                    if(rows.get(i).state()==State.MATCHED_SOURCE_CANDIDATE)
                        positives++;
                }
                if(positives!=matched)
                    throw new IllegalArgumentException(
                        "Port E/F matched-count contradiction");
            } else if(!"UNKNOWN".equals(expectedEdition) ||
                    !"UNKNOWN".equals(expectedPublisherSha256) ||
                    !rows.isEmpty() || matched!=0)
                throw new IllegalArgumentException(
                    "Generic CPU32 cannot inherit Port E/F source");
            rows=List.copyOf(rows);
        }
        public boolean allEightRegistersMatch(){
            return "MC68332".equals(device) && matched==8 && rows.size()==8;
        }
        public String markdown(){
            StringBuilder b=new StringBuilder(
                "## GA-10/16 MC68332 Port E/F field source witness\n\n")
                .append("- Device: ").append(device)
                .append("; edition claim: ").append(expectedEdition)
                .append("; expected publisher SHA-256 (CI ONLY): ")
                .append(expectedPublisherSha256).append(".\n")
                .append("- Matched register diagrams/semantics: ")
                .append(matched).append("/").append(rows.size()).append(".\n")
                .append("- Static complete-byte field source only; no physical ")
                .append("pin level, active direction, IRQ, bus-control or MODCLK ")
                .append("state is inferred.\n\n")
                .append("| Register | Fields | Source folio | State |\n")
                .append("|---|---:|---|---|\n");
            for(Row row:rows)
                b.append("| ").append(row.reviewed().register())
                    .append(" | 8 | ").append(row.reviewed().pageLabel())
                    .append(" | ").append(row.state()).append(" |\n");
            return b.toString();
        }
    }

    private static String normalize(String source){
        return source.replace('\u2014','-').replace('\u2013','-')
            .replace('\u2019',(char)39).replace('\u00a0',' ')
            .replace("\u00ad","").replace("\u0002","")
            .replaceAll("\\s+"," ").strip().toUpperCase(Locale.ROOT);
    }
    private static String page(Map<Integer,String> rawPages,int page){
        String raw=rawPages.get(page);
        if(raw==null || raw.isBlank())return null;
        if(raw.length()>MAX_PAGE_CHARS)
            throw new IllegalArgumentException("Oversized Port E/F page");
        return normalize(raw);
    }
    private static String section(String page,String start,String end){
        int from=page.indexOf(start);
        if(from<0)return null;
        int to=end==null?page.length():page.indexOf(end,from+start.length());
        return page.substring(from,to<0?page.length():to);
    }
    private static boolean ordered(String source,List<String> tokens){
        int at=0;
        for(String token:tokens){
            int next=source.indexOf(token,at);
            if(next<0)return false;
            at=next+token.length();
        }
        return true;
    }
    private static boolean pageIdentity(String page,String folio){
        return page!=null && page.contains("MC68332") &&
            page.contains("USER'S MANUAL") && page.contains(folio);
    }
    private static boolean sourceSection(RegisterSpec spec,String e,String f){
        String page=spec.pageLabel().startsWith("D-8")?e:f;
        String start,end;
        switch(spec.register()){
            case "PORTE0","PORTE1" -> {start="D.2.6 PORTE0/PORTE1";end="D.2.7 DDRE";}
            case "DDRE" -> {start="D.2.7 DDRE";end="D.2.8 PEPAR";}
            case "PEPAR" -> {start="D.2.8 PEPAR";end=null;}
            case "PORTF0","PORTF1" -> {start="D.2.9 PORTF0/PORTF1";end="D.2.10 DDRF";}
            case "DDRF" -> {start="D.2.10 DDRF";end="D.2.11 PFPAR";}
            case "PFPAR" -> {start="D.2.11 PFPAR";end=null;}
            default -> {return false;}
        }
        String part=section(page,start,end);
        if(part==null)return false;
        if(spec.register().startsWith("PORT"))
            return part.contains("INTERNAL DATA LATCH") &&
                part.contains("READ") && part.contains("WRITTEN");
        if(spec.register().startsWith("DDR"))
            return part.contains("CONTROL THE DIRECTION") &&
                part.contains("OUTPUT") && part.contains("INPUT");
        if(spec.register().equals("PEPAR"))
            return part.contains("PORT E PIN ASSIGNMENTS") &&
                ordered(part,List.of("SIZ1","SIZ0","AS","DS","RMC",
                    "AVEC","DSACK1","DSACK0"));
        if(spec.register().equals("PFPAR"))
            return part.contains("PORT F PIN ASSIGNMENTS") &&
                ordered(part,List.of("IRQ7","IRQ6","IRQ5","IRQ4","IRQ3",
                    "IRQ2","IRQ1","MODCLK"));
        return false;
    }

    public static Report inspect(HardwareProfiles.Profile profile,
            Map<Integer,String> rawPages){
        if(profile==null || rawPages==null || rawPages.size()>2 ||
                rawPages.keySet().stream().anyMatch(p->
                    p!=PAGE_E && p!=PAGE_F))
            throw new IllegalArgumentException(
                "Explicit bounded D-8/D-9 Port source required");
        if(!profile.concreteDevice || !"MC68332".equals(profile.id))
            return new Report(profile.id,"UNKNOWN","UNKNOWN",List.of(),0);
        String e=page(rawPages,PAGE_E),f=page(rawPages,PAGE_F);
        List<Row> rows=new ArrayList<>();
        int matched=0;
        for(RegisterSpec spec:REVIEWED){
            HardwareProfiles.Register reg=profile.register(spec.register());
            State state;
            if(reg==null)state=State.REGISTER_MISSING;
            else if(reg.offset!=spec.offset() || reg.widthBits!=8)
                state=State.GEOMETRY_DIFFERENT;
            else if(reg.fields.size()!=8 ||
                    !reg.fields.stream().map(x->x.name).toList().equals(spec.fields()) ||
                    !reg.fields.stream().map(x->x.mask).toList().equals(spec.masks()) ||
                    !reg.fields.stream().map(x->x.meaning).toList()
                        .equals(spec.meanings()))
                state=State.FIELD_INVENTORY_DIFFERENT;
            else if(reg.fields.stream().anyMatch(x->
                    !spec.pageLabel().equals(x.sourcePage)))
                state=State.FIELD_PAGE_DIFFERENT;
            else {
                String p=spec.pageLabel().startsWith("D-8")?e:f;
                if(p==null)state=State.PAGE_TEXT_MISSING;
                else if(!pageIdentity(p,spec.pageLabel().substring(0,3)))
                    state=State.PAGE_IDENTITY_MISMATCH;
                else {
                    String heading=switch(spec.register()){
                        case "PORTE0","PORTE1" -> "D.2.6 PORTE0/PORTE1";
                        case "DDRE" -> "D.2.7 DDRE";
                        case "PEPAR" -> "D.2.8 PEPAR";
                        case "PORTF0","PORTF1" -> "D.2.9 PORTF0/PORTF1";
                        case "DDRF" -> "D.2.10 DDRF";
                        case "PFPAR" -> "D.2.11 PFPAR";
                        default -> "";
                    };
                    if(!p.contains(heading))state=State.REGISTER_SECTION_MISSING;
                    else {
                        String part=switch(spec.register()){
                            case "PORTE0","PORTE1" -> section(p,heading,"D.2.7 DDRE");
                            case "DDRE" -> section(p,heading,"D.2.8 PEPAR");
                            case "PEPAR" -> section(p,heading,null);
                            case "PORTF0","PORTF1" -> section(p,heading,"D.2.10 DDRF");
                            case "DDRF" -> section(p,heading,"D.2.11 PFPAR");
                            default -> section(p,heading,null);
                        };
                        String diagram="NOT USED "+String.join(" ",spec.fields());
                        if(part==null || !p.contains(diagram))
                            state=State.DIAGRAM_LABELS_MISSING;
                        else if(!sourceSection(spec,e,f))
                            state=State.MEANING_OR_ASSIGNMENT_MISSING;
                        else {state=State.MATCHED_SOURCE_CANDIDATE;matched++;}
                    }
                }
            }
            rows.add(new Row(spec,state));
        }
        return new Report(profile.id,EXPECTED_EDITION,
            EXPECTED_PUBLISHER_SHA256,rows,matched);
    }
}
