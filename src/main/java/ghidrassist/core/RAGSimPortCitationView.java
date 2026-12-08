package ghidrassist.core;

import ghidrassist.hardware.HardwareProfiles;
import ghidrassist.hardware.HardwareSimPortFieldWitness;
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
        var report=HardwareSimPortFieldWitness.inspect(
            HardwareProfiles.mc68332(),
            Map.of(222,pages.get(222).text(),223,pages.get(223).text()));
        var sourceRow=report.rows().stream()
            .filter(r->r.reviewed().register().equals(reg))
            .findFirst().orElseThrow();
        if(sourceRow.state()!=
                HardwareSimPortFieldWitness.State.MATCHED_SOURCE_CANDIDATE)
            throw new IllegalArgumentException(
                "INDEXED_PORT_SOURCE_STRUCTURE_MISMATCH: "+sourceRow.state());
        var profile=HardwareProfiles.mc68332().register(reg);
        int page=switch(reg){
            case "PORTE0","PORTE1","DDRE","PEPAR" -> 222;
            case "PORTF0","PORTF1","DDRF","PFPAR" -> 223;
            default -> throw new IllegalArgumentException(
                "Unreviewed Port E/F register");
        };
        String folio=page==222?"D-8":"D-9";
        StringBuilder out=new StringBuilder(
            "DEVICE: MC68332 EXPLICIT; REGISTER: ").append(reg)
            .append("; INDEXED_SOURCE: ").append(file)
            .append("\nEDITION_CLAIM: ").append(report.expectedEdition())
            .append("\nINDEXED_PDF_SHA256: ")
            .append(pages.get(page).indexedSha256())
            .append("\nREVIEWED_FOLIO: ").append(folio)
            .append("/PDF").append(page)
            .append("\nREGISTER_SOURCE_STATE: ").append(sourceRow.state())
            .append("\nALL_8_PORT_REGISTER_SOURCES: ")
            .append(report.allEightRegistersMatch())
            .append("\nSTATUS: INDEXED_TEXT_STRUCTURAL_SOURCE_NOT_CURRENT_FILE_AUTHENTICATION")
            .append("\nCAUTION: static latch/direction/assignment fields only; ")
            .append("no physical pin level, active bus-control, IRQ, MODCLK, ")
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
                .append(f.writeOnceAfterReset)
                .append("\n");
        }
        if(count==0)
            throw new IllegalArgumentException("Unreviewed Port E/F field");
        return out.toString();
    }
}
