package ghidrassist.hardware;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * GA-06/10/16 second-layer publisher evidence for MC68332 Port E/F.
 *
 * The structural witness owns 64 field masks/names and D-8/D-9 diagram
 * checks. This class hashes only source text that the manual actually
 * provides: six register-level semantic excerpts and sixteen assignment
 * table rows. It never fabricates per-bit prose for PE/PF or DDE/DDF.
 */
public final class HardwareSimPortPublisherEvidence {
    private HardwareSimPortPublisherEvidence(){}
    public static final int MAX_EXCERPT_CHARS=4096;
    public static final String EXPECTED_PUBLISHER_SHA256=
        HardwareBitfieldSourceLedger.MC68332_PUBLIC_PDF_SHA256;
    public static final String EXPECTED_EDITION=
        HardwareBitfieldSourceLedger.MC68332_EDITION_CLAIM;

    public record SemanticSpec(String key,int physicalPage,
            String startPhrase,String terminalPhrase) {
        public SemanticSpec {
            if(key==null || !key.matches("[A-Z0-9_/]{3,24}") ||
                    physicalPage<1 || startPhrase==null || startPhrase.isBlank() ||
                    terminalPhrase==null || terminalPhrase.isBlank())
                throw new IllegalArgumentException("Invalid Port semantic source spec");
        }
    }
    public record AssignmentSpec(String field,int physicalPage,
            String portSignal,String controlSignal) {
        public AssignmentSpec {
            if(field==null || !field.matches("P[EF]PA[0-7]") ||
                    physicalPage<1 || portSignal==null ||
                    !portSignal.matches("P[EF][0-7]") ||
                    controlSignal==null || controlSignal.isBlank())
                throw new IllegalArgumentException("Invalid Port assignment source spec");
        }
        public String rowToken(){
            return field+" "+portSignal+" "+controlSignal;
        }
    }
    private static final List<SemanticSpec> SEMANTICS=List.of(
        new SemanticSpec("PORTE",222,
            "PORTE IS AN INTERNAL DATA LATCH","PIN LOGIC LEVEL"),
        new SemanticSpec("DDRE",222,
            "BITS IN THIS REGISTER CONTROL THE DIRECTION OF THE PORT E PIN DRIVERS",
            "ANY TIME"),
        new SemanticSpec("PEPAR",222,
            "BITS IN THIS REGISTER DETERMINE THE FUNCTION OF PORT E PINS",
            "PIN TO I/O PORT E"),
        new SemanticSpec("PORTF",223,
            "PORTF IS AN INTERNAL DATA LATCH","PIN LOGIC LEVEL"),
        new SemanticSpec("DDRF",223,
            "BITS IN THIS REGISTER CONTROL THE DIRECTION OF THE PORT F PIN DRIVERS",
            "ANY TIME"),
        new SemanticSpec("PFPAR",223,
            "BITS IN THIS REGISTER DETERMINE THE FUNCTION OF PORT F PINS",
            "PIN TO PORT F")
    );
    private static final String[] E_CONTROL=
        {"SIZ1","SIZ0","AS","DS","RMC","AVEC","DSACK1","DSACK0"};
    private static final String[] F_CONTROL=
        {"IRQ7","IRQ6","IRQ5","IRQ4","IRQ3","IRQ2","IRQ1","MODCLK"};
    private static List<AssignmentSpec> assignments(){
        List<AssignmentSpec> out=new ArrayList<>();
        for(int bit=7;bit>=0;bit--)
            out.add(new AssignmentSpec("PEPA"+bit,222,"PE"+bit,E_CONTROL[7-bit]));
        for(int bit=7;bit>=0;bit--)
            out.add(new AssignmentSpec("PFPA"+bit,223,"PF"+bit,F_CONTROL[7-bit]));
        return List.copyOf(out);
    }
    private static final List<AssignmentSpec> ASSIGNMENTS=assignments();
    public static List<SemanticSpec> semanticSpecs(){return SEMANTICS;}
    public static List<AssignmentSpec> assignmentSpecs(){return ASSIGNMENTS;}

    public record Excerpt(String key,int physicalPage,String text,String sha256) {
        public Excerpt {
            if(key==null || key.isBlank() || physicalPage<1 ||
                    text==null || text.isBlank() ||
                    text.length()>MAX_EXCERPT_CHARS ||
                    sha256==null || !sha256.matches("[0-9a-f]{64}") ||
                    !HardwareSimPortPublisherEvidence.sha256(text).equals(sha256))
                throw new IllegalArgumentException("Invalid Port publisher excerpt");
        }
    }
    public record Report(String device,String expectedEdition,
            String expectedPublisherSha256,boolean structuralMatch,
            boolean complete,List<Excerpt> semanticExcerpts,
            List<Excerpt> assignmentExcerpts) {
        public Report {
            if(device==null || expectedEdition==null ||
                    expectedPublisherSha256==null ||
                    semanticExcerpts==null || assignmentExcerpts==null ||
                    semanticExcerpts.stream().anyMatch(Objects::isNull) ||
                    assignmentExcerpts.stream().anyMatch(Objects::isNull))
                throw new IllegalArgumentException("Invalid Port publisher report");
            semanticExcerpts=List.copyOf(semanticExcerpts);
            assignmentExcerpts=List.copyOf(assignmentExcerpts);
            if("MC68332".equals(device)) {
                if(!EXPECTED_EDITION.equals(expectedEdition) ||
                        !EXPECTED_PUBLISHER_SHA256.equals(expectedPublisherSha256))
                    throw new IllegalArgumentException(
                        "Foreign publisher identity in Port evidence");
                if(complete && (!structuralMatch ||
                        semanticExcerpts.size()!=SEMANTICS.size() ||
                        assignmentExcerpts.size()!=ASSIGNMENTS.size()))
                    throw new IllegalArgumentException(
                        "Complete Port evidence lacks reviewed source units");
                if(!complete &&
                        (semanticExcerpts.size()>SEMANTICS.size() ||
                         assignmentExcerpts.size()>ASSIGNMENTS.size()))
                    throw new IllegalArgumentException(
                        "Unbounded partial Port evidence");
                for(int i=0;i<semanticExcerpts.size();i++) {
                    var ref=SEMANTICS.get(i);var ex=semanticExcerpts.get(i);
                    if(!ref.key().equals(ex.key()) ||
                            ref.physicalPage()!=ex.physicalPage())
                        throw new IllegalArgumentException(
                            "Reordered/foreign Port semantic excerpt");
                }
                for(int i=0;i<assignmentExcerpts.size();i++) {
                    var ref=ASSIGNMENTS.get(i);var ex=assignmentExcerpts.get(i);
                    if(!ref.field().equals(ex.key()) ||
                            ref.physicalPage()!=ex.physicalPage())
                        throw new IllegalArgumentException(
                            "Reordered/foreign Port assignment excerpt");
                }
            } else if(!"UNKNOWN".equals(expectedEdition) ||
                    !"UNKNOWN".equals(expectedPublisherSha256) ||
                    structuralMatch || complete ||
                    !semanticExcerpts.isEmpty() || !assignmentExcerpts.isEmpty())
                throw new IllegalArgumentException(
                    "Generic CPU32 cannot inherit Port publisher evidence");
        }
        public int sourceUnits(){return semanticExcerpts.size()+assignmentExcerpts.size();}
        public String markdown(){
            return "## GA-10/16 MC68332 Port E/F publisher excerpt evidence\n\n"+
                "- Device: "+device+"; structural witness: "+structuralMatch+
                "; complete reviewed source units: "+complete+".\n"+
                "- Register semantic excerpts: "+semanticExcerpts.size()+
                "/6; assignment rows: "+assignmentExcerpts.size()+"/16.\n"+
                "- Hashes are normalized bounded source-text fingerprints only; "+
                "they require the separate full publisher-PDF SHA gate and do not "+
                "establish current local/RAG bytes, pin state, IRQ/MODCLK or Apply.\n";
        }
    }

    private static String normalize(String source){
        return source.replace('\u2014','-').replace('\u2013','-')
            .replace('\u2019',(char)39).replace('\u00a0',' ')
            .replace("\u00ad","").replace("\u0002","")
            .replaceAll("\\s+"," ").strip().toUpperCase(Locale.ROOT);
    }
    static String sha256(String value){
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch(NoSuchAlgorithmException impossible){
            throw new IllegalStateException(impossible);
        }
    }
    private static String bounded(String page,String start,String end){
        int from=page.indexOf(start);
        if(from<0)return null;
        int finish=page.indexOf(end,from+start.length());
        if(finish<0)return null;
        finish+=end.length();
        if(finish-from>MAX_EXCERPT_CHARS)return null;
        return page.substring(from,finish);
    }
    private static String assignmentExcerpt(String page,
            AssignmentSpec ref,int tableAt) {
        if(page==null || tableAt<0)return null;
        int fieldAt=page.indexOf(ref.field(),tableAt);
        if(fieldAt<0)return null;
        int portAt=page.indexOf(ref.portSignal(),fieldAt+ref.field().length());
        if(portAt<0 || portAt-fieldAt>48)return null;
        int controlAt=page.indexOf(ref.controlSignal(),
            portAt+ref.portSignal().length());
        if(controlAt<0 || controlAt-portAt>48)return null;
        int end=controlAt+ref.controlSignal().length();
        if(end-fieldAt>MAX_EXCERPT_CHARS)return null;
        return page.substring(fieldAt,end);
    }
    private static String page(Map<Integer,String> rawPages,int id){
        String raw=rawPages.get(id);
        if(raw==null || raw.isBlank())return null;
        if(raw.length()>HardwareSimPortFieldWitness.MAX_PAGE_CHARS)
            throw new IllegalArgumentException("Oversized Port publisher page");
        return normalize(raw);
    }

    public static Report inspect(HardwareProfiles.Profile profile,
            Map<Integer,String> rawPages) {
        if(profile==null || rawPages==null || rawPages.size()>2 ||
                rawPages.keySet().stream().anyMatch(p->
                    p!=HardwareSimPortFieldWitness.PAGE_E &&
                    p!=HardwareSimPortFieldWitness.PAGE_F))
            throw new IllegalArgumentException(
                "Explicit bounded D-8/D-9 Port publisher source required");
        if(!profile.concreteDevice || !"MC68332".equals(profile.id))
            return new Report(profile.id,"UNKNOWN","UNKNOWN",
                false,false,List.of(),List.of());
        var structure=HardwareSimPortFieldWitness.inspect(profile,rawPages);
        if(!structure.allEightRegistersMatch())
            return new Report(profile.id,EXPECTED_EDITION,
                EXPECTED_PUBLISHER_SHA256,false,false,List.of(),List.of());
        String e=page(rawPages,222),f=page(rawPages,223);
        List<Excerpt> semantics=new ArrayList<>();
        for(var ref:SEMANTICS) {
            String p=ref.physicalPage()==222?e:f;
            String text=p==null?null:
                bounded(p,ref.startPhrase(),ref.terminalPhrase());
            if(text==null)break;
            semantics.add(new Excerpt(ref.key(),ref.physicalPage(),
                text,sha256(text)));
        }
        List<Excerpt> assignmentRows=new ArrayList<>();
        if(semantics.size()==SEMANTICS.size()) {
            for(var ref:ASSIGNMENTS) {
                String p=ref.physicalPage()==222?e:f;
                String table=ref.physicalPage()==222?
                    "PORT E PIN ASSIGNMENTS":"PORT F PIN ASSIGNMENTS";
                int tableAt=p==null?-1:p.indexOf(table);
                String text=assignmentExcerpt(p,ref,tableAt);
                if(text==null)break;
                assignmentRows.add(new Excerpt(ref.field(),
                    ref.physicalPage(),text,sha256(text)));
            }
        }
        boolean complete=semantics.size()==SEMANTICS.size() &&
            assignmentRows.size()==ASSIGNMENTS.size();
        return new Report(profile.id,EXPECTED_EDITION,
            EXPECTED_PUBLISHER_SHA256,true,complete,semantics,assignmentRows);
    }
}
