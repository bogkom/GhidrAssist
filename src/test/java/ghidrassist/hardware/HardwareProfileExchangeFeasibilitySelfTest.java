package ghidrassist.hardware;

public final class HardwareProfileExchangeFeasibilitySelfTest {
    private HardwareProfileExchangeFeasibilitySelfTest(){}
    private static int checks;
    private static void ok(boolean b,String why){
        checks++; if(!b)throw new AssertionError(why);
    }
    private static void denied(Runnable r,String why){
        boolean bad=false;try{r.run();}catch(IllegalArgumentException expected){bad=true;}
        ok(bad,why);
    }
    public static void main(String[] args){
        var svd=HardwareProfileExchangeFeasibility.assess(
            HardwareProfileExchangeFeasibility.Format.CMSIS_SVD_1_3);
        ok(svd.registerHierarchy() && svd.bitfields() && svd.resetSemantics() &&
            svd.standardDeviceVersion() &&
            !svd.standardManufacturerPdfPageProvenance() &&
            !svd.verifiedImportReady(),
            "CMSIS-SVD maps structure/version/reset but not reviewed manual provenance");
        ok(svd.requiredExternalEvidence().contains("PUBLISHER_PDF_SHA256") &&
            svd.requiredExternalEvidence().contains(
                "REGISTER_FIELD_RESET_SOURCE_PAGES"),
            "SVD requires publisher/page sidecar evidence before verified import");

        var rdl=HardwareProfileExchangeFeasibility.assess(
            HardwareProfileExchangeFeasibility.Format.SYSTEMRDL_2_0);
        ok(rdl.registerHierarchy() && rdl.bitfields() && rdl.resetSemantics() &&
            !rdl.standardDeviceVersion() &&
            !rdl.standardManufacturerPdfPageProvenance() &&
            !rdl.verifiedImportReady(),
            "SystemRDL maps register/reset structure but no standardized MCU/manual identity");
        ok(rdl.requiredExternalEvidence().contains("DEVICE_MODEL_VERSION") &&
            rdl.requiredExternalEvidence().contains("MANUAL_EDITION"),
            "SystemRDL requires explicit device/manual provenance adapter");

        String summary=HardwareProfileExchangeFeasibility.previewSummary();
        ok(summary.contains("VERIFIED_IMPORT=false") &&
            summary.contains("manufacturer PDF provenance sidecar required") &&
            summary.contains("No raw exchange file can auto-register"),
            "preview states the feasibility boundary without auto-promotion");
        boolean immutable=false;
        try{svd.requiredExternalEvidence().clear();}
        catch(UnsupportedOperationException expected){immutable=true;}
        ok(immutable,"required provenance list immutable");
        denied(()->HardwareProfileExchangeFeasibility.assess(null),
            "null exchange format refused");
        System.out.println(
            "HardwareProfileExchangeFeasibilitySelfTest PASS checks="+checks);
    }
}
