package ghidrassist.hardware;

import java.util.List;

/**
 * GA-06: explicit feasibility boundary for common register-description
 * exchange formats. This is a policy/representability assessment only:
 * it does not parse, import or authenticate SVD/SystemRDL files.
 *
 * Sources reviewed for the assessment:
 * - Arm CMSIS-SVD 1.3 device/register schema: device name/version,
 *   peripherals/registers/fields and resetValue/resetMask are standard.
 * - Accellera SystemRDL 2.0: register/field hierarchy, byte addressing and
 *   reset properties are standard.
 *
 * Neither standard by itself is treated as manufacturer-manual provenance
 * for GhidrAssist: explicit manual ID/edition, publisher PDF SHA-256 and
 * physical/printed page evidence remain separate required evidence.
 */
public final class HardwareProfileExchangeFeasibility {
    private HardwareProfileExchangeFeasibility(){}

    public enum Format { CMSIS_SVD_1_3, SYSTEMRDL_2_0 }
    public enum Verdict {
        STRUCTURALLY_FEASIBLE_PROVENANCE_SIDECAR_REQUIRED
    }
    public record Assessment(Format format,String standardVersion,
            boolean registerHierarchy,boolean bitfields,boolean resetSemantics,
            boolean standardDeviceVersion,
            boolean standardManufacturerPdfPageProvenance,
            List<String> requiredExternalEvidence,Verdict verdict) {
        public Assessment {
            if(format==null || standardVersion==null || standardVersion.isBlank() ||
                    requiredExternalEvidence==null || requiredExternalEvidence.isEmpty() ||
                    requiredExternalEvidence.stream().anyMatch(x->x==null || x.isBlank()) ||
                    verdict==null || !registerHierarchy || !bitfields ||
                    !resetSemantics || standardManufacturerPdfPageProvenance)
                throw new IllegalArgumentException(
                    "Invalid external profile exchange feasibility claim");
            requiredExternalEvidence=List.copyOf(requiredExternalEvidence);
        }
        public boolean verifiedImportReady(){ return false; }
        public String summary(){
            return format+" "+standardVersion+
                ": STRUCTURE+BITFIELDS+RESET representable; "+
                "VERIFIED_IMPORT=false; manufacturer PDF provenance sidecar required";
        }
    }

    private static final List<String> COMMON_PROVENANCE=List.of(
        "MANUAL_ID",
        "MANUAL_EDITION",
        "PUBLISHER_PDF_SHA256",
        "PHYSICAL_AND_PRINTED_PAGE_MAPPING",
        "REGISTER_FIELD_RESET_SOURCE_PAGES"
    );

    public static Assessment assess(Format format){
        if(format==null)throw new IllegalArgumentException("Format required");
        return switch(format){
            case CMSIS_SVD_1_3 -> new Assessment(format,"1.3",
                true,true,true,true,false,COMMON_PROVENANCE,
                Verdict.STRUCTURALLY_FEASIBLE_PROVENANCE_SIDECAR_REQUIRED);
            case SYSTEMRDL_2_0 -> new Assessment(format,"2.0",
                true,true,true,false,false,
                List.of("DEVICE_MODEL_VERSION","MANUAL_ID","MANUAL_EDITION",
                    "PUBLISHER_PDF_SHA256","PHYSICAL_AND_PRINTED_PAGE_MAPPING",
                    "REGISTER_FIELD_RESET_SOURCE_PAGES"),
                Verdict.STRUCTURALLY_FEASIBLE_PROVENANCE_SIDECAR_REQUIRED);
        };
    }

    public static String previewSummary(){
        Assessment svd=assess(Format.CMSIS_SVD_1_3);
        Assessment rdl=assess(Format.SYSTEMRDL_2_0);
        return "Exchange feasibility: "+svd.summary()+"; "+rdl.summary()+
            ". No raw exchange file can auto-register a verified MCU profile.";
    }
}
