package ghidrassist.core;

import ghidrassist.hardware.HardwareProfiles;
import ghidrassist.hardware.HardwareSimResetStatusWitness;
import ghidrassist.hardware.HardwareSimResetStatusPublisherPins;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

public final class RAGSimResetStatusCitationView {
    private RAGSimResetStatusCitationView(){}
    public static final List<Integer> PAGES=List.of(221);
    private static String token(String in,String name){
        if(in==null || in.isBlank() || in.length()>240)
            throw new IllegalArgumentException("Invalid "+name);
        for(int i=0;i<in.length();i++)
            if(Character.isISOControl(in.charAt(i)) ||
                    Character.getType(in.charAt(i))==Character.FORMAT)
                throw new IllegalArgumentException("Unsafe source metadata");
        return in.trim();
    }
    public static String render(String device,String filename,String field,
            Map<Integer,RAGIndexedPdfPageEvidence.Page> pages){
        if(!"MC68332".equals(device))
            throw new IllegalArgumentException("Explicit device=MC68332 required");
        String file=token(filename,"filename");
        String target=field==null?null:token(field,"field").toUpperCase(Locale.ROOT);
        if(pages==null || !pages.keySet().equals(Set.of(221)))
            throw new IllegalArgumentException("Exactly physical PDF page 221 required");
        RAGIndexedPdfPageEvidence.requireOneIndexedDocument(pages);
        var page=pages.get(221);
        if(RAGSourceProvenance.inspect("pdf",page.indexedSha256()).pin()!=
                RAGSourceProvenance.Pin.OFFICIAL_MC68332UM_SHA256_AT_INDEX)
            throw new IllegalArgumentException("INDEX_PUBLISHER_SHA_MISMATCH");
        var report=HardwareSimResetStatusWitness.inspect(
            HardwareProfiles.mc68332(),Map.of(221,page.text()));
        StringBuilder out=new StringBuilder(
            "DEVICE: MC68332 EXPLICIT; REGISTER: RSR; INDEXED_SOURCE: ")
            .append(file)
            .append("\nEDITION_CLAIM: ").append(report.expectedEdition())
            .append("\nINDEXED_PDF_SHA256: ").append(page.indexedSha256())
            .append("\nREVIEWED_FOLIO: D-7/PDF221")
            .append("\nALL_7_REVIEWED_TEXT_CANDIDATES: ")
            .append(report.allSevenCandidatesMatch())
            .append("\nALL_7_PINNED_PUBLISHER_EXCERPTS: ")
            .append(HardwareSimResetStatusPublisherPins.allSevenMatch(report))
            .append("\nREGISTER_WRITE_POLICY: READ_ONLY; WRITES_HAVE_NO_EFFECT")
            .append("\nSTATUS: INDEXED_TEXT_NOT_CURRENT_FILE_AUTHENTICATION")
            .append("\nCAUTION: RSR fields are reset-cause status candidates only; ")
            .append("this does not establish which reset occurred, current MCU state, ")
            .append("executed RESET, active VBR/ISR, physical mapping or Apply authority.\n");
        int count=0;
        for(var row:report.rows()){
            var ref=row.reviewed();
            if(target!=null && !ref.field().equals(target))continue;
            count++;
            out.append("FIELD: ").append(ref.field())
                .append(" MASK: 0x")
                .append(Long.toHexString(ref.mask()).toUpperCase(Locale.ROOT))
                .append(" DESCRIPTION_PDF: 221 PRINTED_FOLIO: D-7 STATE: ")
                .append(row.state())
                .append(" INDEXED_EXCERPT_SHA256: ")
                .append(row.excerptSha256()==null?"UNKNOWN":row.excerptSha256())
                .append(" PINNED_PUBLISHER_EXCERPT_SHA256: ")
                .append(HardwareSimResetStatusPublisherPins.expected(ref.field()))
                .append(" MATCHES_PINNED_EXCERPT: ")
                .append(HardwareSimResetStatusPublisherPins.matches(row))
                .append("\n");
            if(row.excerpt()!=null)
                out.append("BOUNDED_INDEXED_EXCERPT: ")
                    .append(row.excerpt()).append("\n");
        }
        if(count==0)
            throw new IllegalArgumentException("Unreviewed RSR field");
        return out.toString();
    }
}
