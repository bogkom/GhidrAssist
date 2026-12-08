package ghidrassist.core;

import ghidrassist.hardware.HardwareProfiles;
import ghidrassist.hardware.HardwareSimPortFieldWitness;
import ghidrassist.hardware.HardwareSimPortPublisherEvidence;
import ghidrassist.hardware.HardwareSimPortPublisherPins;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Read-only indexed citation surface for reviewed MC68332 Port E/F fields. */
public final class RAGSimPortCitationView {
    private RAGSimPortCitationView(){}
    public static final List<Integer> PAGES=List.of(222,223);
    private static final Set<String> REGISTERS=Set.of(
        "PORTE0","PORTE1","DDRE","PEPAR",
        "PORTF0","PORTF1","DDRF","PFPAR");

    private static String token(String in,String name){
        if(in==null || in.isBlank() || in.length()>240)
            throw new IllegalArgumentException("Invalid "+name);
        for(int i=0;i<in.length();i++)
            if(Character.isISOControl(in.charAt(i)) ||
                    Character.getType(in.charAt(i))==Character.FORMAT)
                throw new IllegalArgumentException("Unsafe source metadata");
        return in.trim();
    }
    private static String semanticKey(String register){
        return switch(register){
            case "PORTE0","PORTE1" -> "PORTE";
            case "DDRE" -> "DDRE";
            case "PEPAR" -> "PEPAR";
            case "PORTF0","PORTF1" -> "PORTF";
            case "DDRF" -> "DDRF";
            case "PFPAR" -> "PFPAR";
            default -> throw new IllegalArgumentException("Unreviewed Port E/F register");
        };
    }

    public static String render(String device,String filename,String register,
            String field,Map<Integer,RAGIndexedPdfPageEvidence.Page> pages){
        if(!"MC68332".equals(device))
            throw new IllegalArgumentException("Explicit device=MC68332 required");
        String file=token(filename,"filename");
        String reg=token(register,"register").toUpperCase(Locale.ROOT);
        if(!REGISTERS.contains(reg))
            throw new IllegalArgumentException("Unreviewed Port E/F register");
        String target=field==null?null:token(field,"field").toUpperCase(Locale.ROOT);
        if(pages==null || !pages.keySet().equals(Set.of(222,223)))
            throw new IllegalArgumentException(
                "Exactly physical PDF pages 222 and 223 required");
        RAGIndexedPdfPageEvidence.requireOneIndexedDocument(pages);
        for(int page:PAGES)
            if(RAGSourceProvenance.inspect("pdf",pages.get(page).indexedSha256()).pin()!=
                    RAGSourceProvenance.Pin.OFFICIAL_MC68332UM_SHA256_AT_INDEX)
                throw new IllegalArgumentException("INDEX_PUBLISHER_SHA_MISMATCH");
        Map<Integer,String> raw=Map.of(
            222,pages.get(222).text(),223,pages.get(223).text());
        var structure=HardwareSimPortFieldWitness.inspect(
            HardwareProfiles.mc68332(),raw);
        var sourceRow=structure.rows().stream()
            .filter(r->r.reviewed().register().equals(reg))
            .findFirst().orElseThrow();
        if(sourceRow.state()!=
                HardwareSimPortFieldWitness.State.MATCHED_SOURCE_CANDIDATE)
            throw new IllegalArgumentException(
                "INDEXED_PORT_SOURCE_STRUCTURE_MISMATCH: "+sourceRow.state());
        var publisher=HardwareSimPortPublisherEvidence.inspect(
            HardwareProfiles.mc68332(),raw);
        if(!publisher.complete())
            throw new IllegalArgumentException(
                "INDEXED_PORT_TEXT_SOURCE_INCOMPLETE");
        String semanticKey=semanticKey(reg);
        var semantic=publisher.semanticExcerpts().stream()
            .filter(x->x.key().equals(semanticKey)).findFirst().orElseThrow();
        var profile=HardwareProfiles.mc68332().register(reg);
        int page=reg.contains("E") && !reg.contains("F")?222:223;
        String folio=page==222?"D-8":"D-9";
        StringBuilder out=new StringBuilder(
            "DEVICE: MC68332 EXPLICIT; REGISTER: ").append(reg)
            .append("; INDEXED_SOURCE: ").append(file)
            .append("\nEDITION_CLAIM: ").append(structure.expectedEdition())
            .append("\nINDEXED_PDF_SHA256: ")
            .append(pages.get(page).indexedSha256())
            .append("\nREVIEWED_FOLIO: ").append(folio)
            .append("/PDF").append(page)
            .append("\nREGISTER_SOURCE_STATE: ").append(sourceRow.state())
            .append("\nALL_8_PORT_REGISTER_SOURCES: ")
            .append(structure.allEightRegistersMatch())
            .append("\nALL_22_REVIEWED_TEXT_CANDIDATES: ")
            .append(publisher.complete())
            .append("\nALL_22_PINNED_PUBLISHER_EXCERPTS: ")
            .append(HardwareSimPortPublisherPins.all22Match(publisher))
            .append("\nREGISTER_SEMANTIC_SOURCE_KEY: ").append(semanticKey)
            .append(" INDEXED_EXCERPT_SHA256: ").append(semantic.sha256())
            .append(" PINNED_PUBLISHER_EXCERPT_SHA256: ")
            .append(HardwareSimPortPublisherPins.expectedSemantic(semanticKey))
            .append(" MATCHES_PINNED_EXCERPT: ")
            .append(HardwareSimPortPublisherPins.matchesSemantic(semantic))
            .append("\nBOUNDED_INDEXED_REGISTER_SEMANTIC: ")
            .append(semantic.text())
            .append("\nSTATUS: INDEXED_TEXT_NOT_CURRENT_FILE_AUTHENTICATION")
            .append("\nCAUTION: PE/PF and DDE/DDF fields use one reviewed ")
            .append("register-level semantic excerpt plus structural per-bit masks; ")
            .append("only PEPAR/PFPAR have individual assignment-row excerpts. ")
            .append("No physical pin level, active bus-control, IRQ, MODCLK, ")
            .append("firmware execution or Apply authority is established.\n");
        int count=0;
        for(var f:profile.fields){
            if(target!=null && !f.name.equals(target))continue;
            count++;
            out.append("FIELD: ").append(f.name)
                .append(" MASK: 0x")
                .append(Integer.toHexString(f.mask).toUpperCase(Locale.ROOT))
                .append(" MEANING: ").append(f.meaning)
                .append(" DESCRIPTION_PDF: ").append(page)
                .append(" PRINTED_FOLIO: ").append(folio)
                .append(" WRITE_ONCE_AFTER_RESET: ")
                .append(f.writeOnceAfterReset);
            if(reg.equals("PEPAR") || reg.equals("PFPAR")){
                var assignment=publisher.assignmentExcerpts().stream()
                    .filter(x->x.key().equals(f.name)).findFirst().orElseThrow();
                out.append(" ASSIGNMENT_INDEXED_EXCERPT_SHA256: ")
                    .append(assignment.sha256())
                    .append(" ASSIGNMENT_PINNED_PUBLISHER_EXCERPT_SHA256: ")
                    .append(HardwareSimPortPublisherPins.expectedAssignment(f.name))
                    .append(" ASSIGNMENT_MATCHES_PINNED_EXCERPT: ")
                    .append(HardwareSimPortPublisherPins.matchesAssignment(assignment))
                    .append(" BOUNDED_INDEXED_ASSIGNMENT: ")
                    .append(assignment.text());
            }else{
                out.append(" FIELD_TEXT_SCOPE: REGISTER_LEVEL_SEMANTIC_PLUS_STRUCTURAL_MASK");
            }
            out.append("\n");
        }
        if(count==0)
            throw new IllegalArgumentException("Unreviewed Port E/F field");
        return out.toString();
    }
}
